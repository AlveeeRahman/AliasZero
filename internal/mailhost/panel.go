package mailhost

import (
	"context"
	_ "embed"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed panel.css
var panelCSS []byte

//go:embed panel.html
var panelHTML string

var panelTmpl = template.Must(template.New("panel").Parse(panelHTML))

// Panel is the customer web page: add a domain, see the DNS records to
// publish, check them, and make mailboxes once they are in place. Each
// customer reaches it through their own secret link, /c/<token>. It is meant
// to listen on 127.0.0.1 behind the operator's https reverse proxy.
type Panel struct {
	Store    *Store
	Backend  Backend
	Resolver Resolver
	Log      *slog.Logger
	Now      func() time.Time
	// SendsPerHour is how many messages one mailbox may send in an hour.
	// The mail server enforces it. No mailbox is made until it is in place.
	SendsPerHour int
	// PublicURL is the panel's address as customers see it, such as
	// https://mail-panel.example.com. A form whose Origin is any other
	// scheme, host or port is refused.
	PublicURL string

	mu        sync.Mutex
	lastCheck map[int64]time.Time
	results   map[int64][]Check
}

// checkEvery is the least time between two DNS checks of one domain.
const checkEvery = 5 * time.Second

// RecheckEvery is how often the records of a ready domain are checked again.
// A domain stays ready after a record goes, because its mailboxes already
// exist, but receivers look the records up for every message: the SPF
// record (RFC 7208 section 4), the DKIM key (RFC 6376 section 6.1.2), the
// DMARC policy (RFC 7489 section 6.6.3) and the MX for each delivery (RFC
// 5321 section 5.1). So a record removed after setup quietly sends the
// customer's mail to spam or stops it arriving, and the panel says so.
const RecheckEvery = 24 * time.Hour

// recheckBatch caps how many domains one pass checks, so a large list is
// spread over several passes rather than sent to DNS at once.
const recheckBatch = 200

// Handler returns the panel's routes.
func (p *Panel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /mailhost.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(panelCSS)
	})
	mux.HandleFunc("GET /c/{token}", p.page)
	mux.HandleFunc("POST /c/{token}/domains", p.addDomain)
	mux.HandleFunc("POST /c/{token}/domains/{name}/check", p.check)
	mux.HandleFunc("POST /c/{token}/domains/{name}/mailboxes", p.addMailbox)
	return p.headers(mux)
}

func (p *Panel) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		if r.URL.Path != "/mailhost.css" {
			h.Set("Cache-Control", "no-store")
		}
		if r.Method == http.MethodPost && !sameOrigin(r, p.PublicURL) {
			http.Error(w, "This form must be sent from the panel page.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		next.ServeHTTP(w, r)
	})
}

// sameOrigin refuses a form posted from another site. Browsers send
// Sec-Fetch-Site; older ones send Origin. An origin is the scheme, host and
// port together (RFC 6454 section 4), so Origin is compared with all three
// of the panel's public address. Without one (tests) it is compared with the
// request's Host.
func sameOrigin(r *http.Request, public string) bool {
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" {
		return s == "same-origin"
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" {
		return false
	}
	if public == "" {
		return strings.EqualFold(u.Host, r.Host)
	}
	want, err := url.Parse(public)
	return err == nil && origin(u) == origin(want)
}

// origin is the scheme://host:port of an address, in lower case, with the
// scheme's default port written out.
func origin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

type domainView struct {
	Domain    Domain
	Verified  bool
	Ownership Check
	Checks    []Check
	Mailboxes []Mailbox
	// Missing lists the required records the last check of a ready domain
	// found missing or wrong, and CheckedAt is when that was.
	Missing   []string
	CheckedAt time.Time
	// MailHost is the mail server's host name for mail app settings, read
	// from the MX record (or the _imaps._tcp SRV record) Stalwart gave for
	// the domain. Empty until the DNS records have been checked.
	MailHost string
	// Lost is set once the domain was released because its ownership
	// record stayed gone.
	Lost bool
	// AuthBad names the SPF and DMARC records the last check found wrong
	// or gone, which stops new mailboxes, and Held is set once that has
	// lasted AuthFailLimit daily checks.
	AuthBad []string
	Held    bool
}

// mailHost is the server host name in the checked records: the MX target,
// or failing that the target of the _imaps._tcp SRV record (RFC 6186
// section 3.2).
func mailHost(checks []Check) string {
	for _, c := range checks {
		if c.Type == "MX" {
			if f := strings.Fields(c.Want); len(f) == 2 {
				return strings.TrimSuffix(f[1], ".")
			}
		}
	}
	for _, c := range checks {
		if c.Type == "SRV" && strings.HasPrefix(c.Name, "_imaps._tcp.") {
			if f := strings.Fields(c.Want); len(f) == 4 && f[3] != "." {
				return strings.TrimSuffix(f[3], ".")
			}
		}
	}
	return ""
}

type pageData struct {
	Token    string
	Customer Customer
	Domains  []domainView
	Message  string
	Error    string
}

func (p *Panel) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Panel) customer(w http.ResponseWriter, r *http.Request) (Customer, bool) {
	c, err := p.Store.CustomerByToken(r.Context(), r.PathValue("token"))
	if err != nil {
		// The same answer whether the link is wrong or the lookup failed, so
		// the page gives nothing away about which links exist.
		http.Error(w, "This link doesn't open a mail panel. Ask your provider for a new one.", http.StatusNotFound)
		if !errors.Is(err, ErrNotFound) {
			p.Log.Error("mailhost: customer lookup", "err", err)
		}
		return c, false
	}
	return c, true
}

func (p *Panel) render(w http.ResponseWriter, r *http.Request, c Customer, msg, errMsg string) {
	ctx := r.Context()
	d := pageData{Token: r.PathValue("token"), Customer: c, Message: msg, Error: errMsg}
	domains, err := p.Store.Domains(ctx, c.ID)
	if err != nil {
		p.Log.Error("mailhost: list domains", "err", err)
		http.Error(w, "Something went wrong. Please try again.", http.StatusInternalServerError)
		return
	}
	p.mu.Lock()
	for _, dom := range domains {
		v := domainView{Domain: dom, Verified: !dom.VerifiedAt.IsZero(), Missing: dom.DNSMissing, CheckedAt: dom.DNSCheckedAt, Lost: !dom.LostAt.IsZero(), Ownership: Check{
			Label: "Proves you own the domain", Name: VerifyName(dom.Name), Type: "TXT", Want: VerifyValue(dom.VerifyToken), Required: true,
			OK: !dom.ProvenAt.IsZero() && dom.OwnerMissing == 0,
		}}
		if !dom.ProvenAt.IsZero() && dom.OwnerMissing > 0 {
			v.Ownership.Warn = ownerGoneWarn
		}
		if v.Verified {
			v.AuthBad, v.Held = authMissing(dom), !dom.HeldAt.IsZero()
		}
		if res, ok := p.results[dom.ID]; ok && len(res) > 0 {
			v.Ownership = res[0]
			v.Checks = res[1:]
			v.MailHost = mailHost(v.Checks)
		}
		d.Domains = append(d.Domains, v)
	}
	p.mu.Unlock()
	for i := range d.Domains {
		if d.Domains[i].Verified {
			d.Domains[i].Mailboxes, _ = p.Store.Mailboxes(ctx, d.Domains[i].Domain.ID)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if errMsg != "" {
		w.WriteHeader(http.StatusBadRequest)
	}
	if err := panelTmpl.Execute(w, d); err != nil {
		p.Log.Error("mailhost: render", "err", err)
	}
}

func (p *Panel) page(w http.ResponseWriter, r *http.Request) {
	if c, ok := p.customer(w, r); ok {
		p.render(w, r, c, "", "")
	}
}

var domainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// ValidDomain reports whether name is a plain domain name: lower case
// letters, digits and hyphens, at least two labels, punycode for other
// scripts. A label with "--" in its third and fourth places is reserved for
// A-labels (RFC 5890 section 2.3.1), so it must start xn-- and decode to a
// valid name under IDNA2008 (idnaNames), the same name Stalwart stores for
// it, and its letters must be in one script (oneScript).
func ValidDomain(name string) bool {
	if len(name) > 253 || !domainRE.MatchString(name) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 4 || label[2:4] != "--" {
			continue
		}
		if !strings.HasPrefix(label, "xn--") {
			return false
		}
		u, err := idnaNames.ToUnicode(label)
		if err != nil || u == label {
			return false
		}
		if a, err := idnaNames.ToASCII(u); err != nil || a != label {
			return false
		}
		if !oneScript(u) {
			return false
		}
	}
	return true
}

// hasSpaceOrControl reports whether a typed name holds whitespace, a
// control character or an invisible format character (such as a zero width
// space or a direction override) anywhere. Such input is refused as typed
// rather than trimmed, so what the customer sees is the name they get.
func hasSpaceOrControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError
	}) >= 0
}

var localRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)

// ValidLocal reports whether local is a mailbox name the panel accepts.
func ValidLocal(local string) bool {
	return localRE.MatchString(local) && !strings.Contains(local, "..")
}

func (p *Panel) redirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/c/"+url.PathEscape(r.PathValue("token")), http.StatusSeeOther)
}

func (p *Panel) addDomain(w http.ResponseWriter, r *http.Request) {
	c, ok := p.customer(w, r)
	if !ok {
		return
	}
	typed := r.FormValue("domain")
	name := strings.TrimSuffix(strings.ToLower(typed), ".")
	if hasSpaceOrControl(typed) || !ValidDomain(name) {
		p.render(w, r, c, "", "That doesn't look like a domain name. Type it like example.com.")
		return
	}
	switch _, err := p.Store.AddDomain(r.Context(), c, name); {
	case errors.Is(err, ErrLimit):
		p.render(w, r, c, "", "You have added as many domains as your plan allows.")
	case errors.Is(err, ErrTaken):
		p.render(w, r, c, "", "That domain is already in your list.")
	case errors.Is(err, ErrHeld):
		p.render(w, r, c, "", takenMsg)
	case err != nil:
		p.Log.Error("mailhost: add domain", "err", err)
		p.render(w, r, c, "", "Something went wrong. Please try again.")
	default:
		p.redirect(w, r)
	}
}

func (p *Panel) check(w http.ResponseWriter, r *http.Request) {
	c, ok := p.customer(w, r)
	if !ok {
		return
	}
	d, err := p.Store.Domain(r.Context(), c.ID, r.PathValue("name"))
	if err != nil {
		// The same answer whether or not the name is hosted for someone
		// else, so the panel can't be used to find out.
		p.render(w, r, c, "", "That domain isn't in your list. Add it to see its ownership record.")
		return
	}
	p.mu.Lock()
	p.initMaps()
	wait := p.now().Sub(p.lastCheck[d.ID]) < checkEvery
	if !wait {
		p.lastCheck[d.ID] = p.now()
	}
	p.mu.Unlock()
	if wait {
		p.render(w, r, c, "", "Please wait a few seconds before checking again.")
		return
	}
	checks, ready, err := p.runCheck(r.Context(), d)
	if errors.Is(err, ErrTaken) {
		p.render(w, r, c, "", takenMsg)
		return
	}
	if errors.Is(err, errMoving) {
		p.render(w, r, c, "", "Your ownership is proven. The domain's mail is still being moved off an earlier setup on this server, and your provider has been told. Please check again later.")
		return
	}
	if err != nil {
		p.Log.Error("mailhost: check domain", "err", err)
		p.render(w, r, c, "", "The mail server didn't answer. Please try again in a minute.")
		return
	}
	p.mu.Lock()
	p.results[d.ID] = checks
	p.mu.Unlock()
	if d.VerifiedAt.IsZero() && ready {
		d.VerifiedAt = p.now()
	}
	if !d.VerifiedAt.IsZero() && conclusive(checks) {
		if err := p.Store.SetDNSState(r.Context(), d.ID, p.now(), missingRecords(checks)); err != nil {
			p.Log.Error("mailhost: record DNS state", "err", err)
		}
		if len(authProblems(d.Name, checks)) == 0 {
			// The customer's own check lifts a hold, but only the daily
			// check counts failing days.
			if err := p.liftHold(r.Context(), d); err != nil {
				p.Log.Error("mailhost: lift hold", "err", err)
			}
		}
	}
	msg := "Some records are missing or different. Add the ones marked Missing, then check again. DNS changes can take a while to show."
	if ready {
		msg = "Everything is in place. You can make mailboxes now."
	} else if !checks[0].OK {
		msg = "The ownership record isn't there yet. Add it at your DNS provider, then check again."
	}
	p.render(w, r, c, msg, "")
}

// takenMsg answers a customer whose ownership record is published but whose
// claim can't be proven, because another account holds the name. Only
// someone who controls the domain's DNS gets this far, so it says no more
// than that the domain can't be set up for them.
const takenMsg = "This domain can't be set up on your account. If it is yours, ask your provider."

func (p *Panel) initMaps() {
	if p.lastCheck == nil {
		p.lastCheck, p.results = map[int64]time.Time{}, map[int64][]Check{}
	}
}

// missingRecords names each required record a check found missing or wrong.
func missingRecords(checks []Check) []string {
	var out []string
	for _, c := range checks {
		if c.Required && !c.OK {
			if c.Name == "" {
				out = append(out, c.Type+" "+c.Label)
			} else {
				out = append(out, c.Type+" "+c.Name)
			}
		}
	}
	return out
}

// conclusive reports whether every DNS lookup behind the checks got an
// answer. A lookup that failed (a timeout, or a server error rather than "no
// such record") says nothing about the record, so it is never reported to
// the customer as missing.
func conclusive(checks []Check) bool {
	for _, c := range checks {
		if len(c.Found) == 1 && c.Found[0] == lookupFailed {
			return false
		}
	}
	return true
}

// Recheck checks again the records of every ready domain not checked in the
// last RecheckEvery, and records what is missing so the customer's panel
// shows it. It logs a warning for the operator when a domain loses a record
// and a note when the records are back. A domain whose check could not finish
// (the mail server or DNS didn't answer) keeps its last state and is tried on
// the next pass. It returns how many domains it checked.
func (p *Panel) Recheck(ctx context.Context) (int, error) {
	due, err := p.Store.DueForRecheck(ctx, p.now().Add(-RecheckEvery), recheckBatch)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range due {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		checks, _, err := p.runCheck(ctx, d)
		if errors.Is(err, ErrTaken) {
			// A released domain whose record is back, but another account
			// has proven the name since. It stays released.
			checks, err = []Check{CheckOwnership(ctx, p.Resolver, d.Name, d.VerifyToken)}, nil
			checks[0].OK = false
		}
		if err != nil {
			p.Log.Warn("mail hosting: daily DNS check could not finish", "domain", d.Name, "err", err)
			continue
		}
		if !conclusive(checks) {
			p.Log.Warn("mail hosting: daily DNS check got no answer from DNS, trying again later", "domain", d.Name)
			continue
		}
		missing := missingRecords(checks)
		if err := p.Store.SetDNSState(ctx, d.ID, p.now(), missing); err != nil {
			return n, err
		}
		if err := p.countOwnership(ctx, d, checks[0].OK); err != nil {
			return n, err
		}
		if err := p.countAuth(ctx, d, checks); err != nil {
			return n, err
		}
		p.mu.Lock()
		p.initMaps()
		p.results[d.ID] = checks
		p.mu.Unlock()
		n++
		switch {
		case len(missing) > 0 && strings.Join(missing, "\n") != strings.Join(d.DNSMissing, "\n"):
			p.Log.Warn("mail hosting: a ready domain is missing DNS records, its mail may go to spam or not arrive",
				"domain", d.Name, "customer", d.CustomerID, "missing", strings.Join(missing, ", "))
		case len(missing) == 0 && len(d.DNSMissing) > 0:
			p.Log.Info("mail hosting: a domain's DNS records are back", "domain", d.Name, "customer", d.CustomerID)
		}
	}
	return n, nil
}

// countOwnership counts a daily check of a proven domain whose ownership
// record was gone, and releases the domain once OwnerMissLimit checks in a
// row found it gone. Nothing is deleted: the domain and its mailboxes stay
// on the mail server, for the operator to move or remove.
func (p *Panel) countOwnership(ctx context.Context, d Domain, found bool) error {
	if d.ProvenAt.IsZero() || found {
		return nil // runCheck starts the count again when the record is found
	}
	n := d.OwnerMissing + 1
	if n < OwnerMissLimit {
		if n == 1 {
			p.Log.Warn("mail hosting: a domain's ownership record is gone, the domain is released if it stays gone",
				"domain", d.Name, "customer", d.CustomerID)
		}
		return p.Store.SetOwnerMissing(ctx, d.ID, n)
	}
	if err := p.Store.Release(ctx, d.ID, p.now()); err != nil {
		return err
	}
	p.Log.Warn("mail hosting: a domain's ownership record stayed gone, the domain is released and another account may prove it; its mailboxes are still on the mail server",
		"domain", d.Name, "customer", d.CustomerID, "checks", n)
	return nil
}

// authProblems returns the required SPF and DMARC checks of a domain that
// failed. These are the records that decide whether mail forged From the
// domain is refused: an SPF record that lets strangers' servers pass, or a
// DMARC record that is gone or has no policy, lets such mail through at
// every receiver, the mail server this panel drives included. A failed
// lookup is not a failure (see conclusive).
func authProblems(domain string, checks []Check) []Check {
	var out []Check
	for _, c := range checks {
		if !c.Required || c.OK || c.Type != "TXT" || (len(c.Found) == 1 && c.Found[0] == lookupFailed) {
			continue
		}
		if (c.Name == domain && strings.HasPrefix(c.Want, "v=spf1")) || c.Name == "_dmarc."+domain {
			out = append(out, c)
		}
	}
	return out
}

// authMissing names the SPF and DMARC records the domain's last recorded
// check found wrong or gone ("SPF", "DMARC").
func authMissing(d Domain) []string {
	var out []string
	for _, m := range d.DNSMissing {
		switch m {
		case "TXT " + d.Name:
			out = append(out, "SPF")
		case "TXT _dmarc." + d.Name:
			out = append(out, "DMARC")
		}
	}
	return out
}

// countAuth counts a daily check that found a ready domain's SPF or DMARC
// record wrong or gone, holds the domain once AuthFailLimit checks in a row
// did, and lifts the hold when a check finds both right.
func (p *Panel) countAuth(ctx context.Context, d Domain, checks []Check) error {
	probs := authProblems(d.Name, checks)
	if len(probs) == 0 {
		return p.liftHold(ctx, d)
	}
	n := d.AuthFailing + 1
	held := d.HeldAt
	switch {
	case n == 1:
		p.Log.Warn("mail hosting: a ready domain's SPF or DMARC record lets mail forged From the domain through, so the panel makes no new mailboxes on it until the customer fixes it",
			"domain", d.Name, "customer", d.CustomerID, "records", strings.Join(authMissing(Domain{Name: d.Name, DNSMissing: missingRecords(checks)}), ", "))
	case n >= AuthFailLimit && held.IsZero():
		held = p.now()
		p.Log.Warn("mail hosting: a domain is held: its SPF or DMARC record has let mail forged From it through for several daily checks. Stalwart still delivers mail to and from its mailboxes, and mail forged From it can still pass SPF and DMARC at receivers, Stalwart included. Ask the customer to fix the record; to stop the domain's mail in the meantime, turn the domain off in Stalwart (Domain, enable)",
			"domain", d.Name, "customer", d.CustomerID, "checks", n)
	}
	return p.Store.SetAuthState(ctx, d.ID, n, held)
}

// liftHold clears a domain's failing count and hold once its SPF and DMARC
// records are right again.
func (p *Panel) liftHold(ctx context.Context, d Domain) error {
	if d.AuthFailing == 0 && d.HeldAt.IsZero() {
		return nil
	}
	if !d.HeldAt.IsZero() {
		p.Log.Info("mail hosting: a held domain's SPF and DMARC records are right again, the hold is lifted", "domain", d.Name, "customer", d.CustomerID)
	}
	return p.Store.SetAuthState(ctx, d.ID, 0, time.Time{})
}

// errMoving means a new owner proved a domain whose earlier records still
// have mailboxes on the mail server, so it isn't handed over yet.
var errMoving = errors.New("the domain's earlier mailboxes are still on the mail server")

const ownerGoneWarn = "The ownership record is missing. Put it back: a domain whose ownership record stays missing is released, and whoever controls its DNS can then prove it."

// runCheck checks ownership first. Only a proven domain is added to the mail
// server, so nobody can claim a domain that isn't theirs, and the first
// customer to publish their ownership record wins a name two have claimed.
// Then it compares the server's records with DNS and marks the domain ready
// when every required one is published.
func (p *Panel) runCheck(ctx context.Context, d Domain) ([]Check, bool, error) {
	own := CheckOwnership(ctx, p.Resolver, d.Name, d.VerifyToken)
	if !own.OK && d.ProvenAt.IsZero() {
		return []Check{own}, false, nil
	}
	if d.ProvenAt.IsZero() {
		if err := p.Store.Prove(ctx, d, p.now()); err != nil {
			return nil, false, err
		}
		d.ProvenAt = p.now()
	} else if own.OK && d.OwnerMissing > 0 {
		if err := p.Store.SetOwnerMissing(ctx, d.ID, 0); err != nil {
			return nil, false, err
		}
	} else if !own.OK && conclusive([]Check{own}) {
		// The record must stay: the daily check counts the days it is gone
		// and releases the domain if it stays gone (see countOwnership).
		own.Warn = ownerGoneWarn
	} else if !own.OK {
		own.OK = true // the lookup failed, which says nothing either way
	}
	if d.BackendID == "" {
		if held, err := p.Store.OthersHaveMailboxes(ctx, d); err != nil {
			return nil, false, err
		} else if held {
			p.Log.Warn("mail hosting: a released domain was proven by a new account, but the earlier account's mailboxes are still on the mail server. Move or remove them in Stalwart, then run aliaszero mailhost release with the domain",
				"domain", d.Name, "customer", d.CustomerID)
			return nil, false, errMoving
		}
		id, err := p.Backend.EnsureDomain(ctx, d.Name)
		if err != nil {
			return nil, false, err
		}
		if err := p.Store.SetBackendID(ctx, d.ID, id); err != nil {
			return nil, false, err
		}
		d.BackendID = id
	}
	zone, err := p.Backend.DomainZone(ctx, d.BackendID)
	if err != nil {
		return nil, false, err
	}
	records := ParseZone(zone)
	checks := append([]Check{own}, CheckZone(ctx, p.Resolver, d.Name, records)...)
	if !hasDKIM(records) {
		checks = append(checks, Check{Label: "Signs outgoing mail (DKIM). The mail server is still making the RSA key, check again in a minute", Type: "TXT", Required: true})
	}
	ready := Ready(checks)
	if ready && d.VerifiedAt.IsZero() {
		if err := p.Store.SetVerified(ctx, d.ID, p.now()); err != nil {
			return nil, false, err
		}
	}
	return checks, ready, nil
}

// hasDKIM reports whether the zone lists an RSA DKIM key. Stalwart makes an
// Ed25519 key and an RSA key, and lists each once it exists. Many receivers
// don't check Ed25519 signatures (RFC 8463), so a domain is only ready once
// the RSA key is there too.
func hasDKIM(rs []Record) bool {
	for _, r := range rs {
		if r.Type == "TXT" && strings.Contains(r.Name, "._domainkey.") && dkimKey(r.Value) != "" {
			k := "rsa" // RFC 6376 3.6.1: k= defaults to rsa
			for _, part := range strings.Split(r.Value, ";") {
				if n, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && strings.TrimSpace(n) == "k" {
					k = strings.ToLower(strings.TrimSpace(v))
				}
			}
			if k == "rsa" {
				return true
			}
		}
	}
	return false
}

// LockScripts brings every mailbox on the domains the panel added to the
// mail server under the rule new mailboxes get: no filter scripts of their
// own, no active script that could send as another customer, and no
// sharing with accounts on other domains (see Backend.LockUserScripts).
// Each change is logged for the operator. It returns the changes.
func (p *Panel) LockScripts(ctx context.Context) ([]string, error) {
	ids, err := p.Store.BackendDomainIDs(ctx)
	if err != nil {
		return nil, err
	}
	changes, err := p.Backend.LockUserScripts(ctx, ids)
	for _, c := range changes {
		p.Log.Warn("mail hosting: changed a hosted mailbox so it can't send as, or share mail into, another customer's mailbox", "change", c)
	}
	return changes, err
}

// LogSettings warns the operator about each mail server setting that isn't
// in place, with what to change.
func LogSettings(log *slog.Logger, settings []Setting) {
	for _, st := range settings {
		if !st.OK {
			log.Warn("mail hosting: a check against forged mail is not in place on Stalwart", "check", st.Name, "fix", st.Note)
		}
	}
}

// authRefusal tells the customer why no mailbox is made on a domain whose
// SPF or DMARC record is wrong, with the reason the last check gave when
// the panel still has it.
func (p *Panel) authRefusal(d Domain, bad []string) string {
	what := "SPF or DMARC record lets"
	switch len(bad) {
	case 1:
		what = bad[0] + " record lets"
	case 2:
		what = "SPF and DMARC records let"
	}
	msg := "New mailboxes can't be made on " + d.Name + " while its " + what + " mail forged with the domain through."
	p.mu.Lock()
	res := p.results[d.ID]
	p.mu.Unlock()
	for _, c := range authProblems(d.Name, res) {
		if c.Warn != "" {
			msg += " " + c.Warn
		} else {
			msg += " The record at " + c.Name + " is missing or doesn't match the one shown below."
		}
	}
	return msg + " Fix it as shown below, then press Check DNS."
}

// MinPassword is the shortest mailbox password the panel accepts.
const MinPassword = 12

func (p *Panel) addMailbox(w http.ResponseWriter, r *http.Request) {
	c, ok := p.customer(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	d, err := p.Store.Domain(ctx, c.ID, r.PathValue("name"))
	if err != nil || d.VerifiedAt.IsZero() || d.BackendID == "" || d.ProvenAt.IsZero() {
		p.render(w, r, c, "", "Check the domain's DNS records first. Mailboxes can be made once they are all in place.")
		return
	}
	if bad := authMissing(d); len(bad) > 0 || !d.HeldAt.IsZero() {
		p.render(w, r, c, "", p.authRefusal(d, bad))
		return
	}
	local := strings.ToLower(strings.TrimSpace(r.FormValue("local")))
	password := r.FormValue("password")
	switch {
	case !ValidLocal(local):
		p.render(w, r, c, "", "Use letters, digits, dots, hyphens or underscores for the mailbox name, such as support or jane.doe.")
		return
	case len(password) < MinPassword || len(password) > 256:
		p.render(w, r, c, "", "Pick a password of at least 12 characters.")
		return
	case password != r.FormValue("password2"):
		p.render(w, r, c, "", "The two passwords don't match.")
		return
	}
	id, err := p.Store.ReserveMailbox(ctx, c, d, local)
	switch {
	case errors.Is(err, ErrLimit):
		p.render(w, r, c, "", "You have made as many mailboxes as your plan allows.")
		return
	case errors.Is(err, ErrTaken):
		p.render(w, r, c, "", "That mailbox already exists.")
		return
	case err != nil:
		p.Log.Error("mailhost: reserve mailbox", "err", err)
		p.render(w, r, c, "", "Something went wrong. Please try again.")
		return
	}
	if err := p.Backend.EnsureSendLimit(ctx, p.SendsPerHour); err != nil {
		_ = p.Store.DropMailbox(ctx, id)
		p.Log.Error("mailhost: sending limit", "err", err)
		p.render(w, r, c, "", "The mail server isn't ready to make mailboxes. Please try again later.")
		return
	}
	settings, err := p.Backend.EnsureMailChecks(ctx)
	if err != nil {
		_ = p.Store.DropMailbox(ctx, id)
		p.Log.Error("mailhost: checks against forged mail", "err", err)
		p.render(w, r, c, "", "The mail server isn't ready to make mailboxes. Please try again later.")
		return
	}
	LogSettings(p.Log, settings)
	bid, err := p.Backend.CreateMailbox(ctx, local, d.BackendID, password, c.QuotaMB<<20)
	if err != nil {
		_ = p.Store.DropMailbox(ctx, id)
		p.Log.Error("mailhost: create mailbox", "err", err)
		p.render(w, r, c, "", "The mail server didn't make the mailbox. Please try again, or pick a different password if it was refused.")
		return
	}
	if err := p.Store.FinishMailbox(ctx, id, bid); err != nil {
		p.Log.Error("mailhost: record mailbox", "err", err)
	}
	p.redirect(w, r)
}
