package server

import (
	"net"
	"net/http"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
)

// KeyPublisher gives the public key for one address on the domain.
type KeyPublisher interface {
	Cert(addr string) ([]byte, error)
}

// WKD serves the relay key in a Web Key Directory (the direct and the
// advanced method of draft-koch-openpgp-webkey-service), so mail apps that
// look keys up, Proton Mail and GnuPG among them, can encrypt to an alias or
// a reply address.
type WKD struct {
	Keys KeyPublisher
	// Domains are the relay's domains, the main one first. A lookup by the
	// advanced method names its domain in the path, and one by the direct
	// method is for the Host it was sent to, or the main domain when that
	// is not one of them.
	Domains []string
	// Serve says whether a local part is one of this relay's addresses on
	// domain.
	Serve func(local, domain string) bool
	// Fixed maps the WKD hash of each alias's local part to that local
	// part, so an alias can be found without the l= parameter. A reply
	// address needs l=, because its hash can't be turned back into it.
	Fixed map[string]string
	// Current, when set, gives Domains and Fixed as they are now, so
	// domains and addresses added while the service runs are served too.
	Current func() (domains []string, fixed map[string]string)
}

func (s *Server) wkd(w http.ResponseWriter, r *http.Request) {
	s.initLimits()
	key, limited := s.source(r)
	if limited && s.misses.Empty(key) {
		tooMany(w)
		return
	}
	// A lookup for an address the relay does not serve uses up one of the
	// source's misses, so the directory can't be used to try names fast.
	notFound := func() {
		if limited {
			s.misses.Allow(key)
		}
		http.NotFound(w, r)
	}
	k := s.WKD
	domains, fixed := k.Domains, k.Fixed
	if k.Current != nil {
		domains, fixed = k.Current()
	}
	rest := strings.TrimPrefix(r.URL.Path, "/.well-known/openpgpkey/")
	domain := domainFor(r.Host, domains)
	if d, after, ok := strings.Cut(rest, "/"); ok && d != "hu" {
		domain = ""
		for _, o := range domains {
			if strings.EqualFold(d, o) {
				domain = strings.ToLower(o)
			}
		}
		if domain == "" {
			notFound()
			return
		}
		rest = after
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if rest == "policy" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		return
	}
	hash, ok := strings.CutPrefix(rest, "hu/")
	if !ok || len(hash) != 32 || strings.Contains(hash, "/") {
		notFound()
		return
	}
	local, found := fixed[hash]
	if !found {
		local = r.URL.Query().Get("l")
		if local == "" || pgp.Hash(local) != hash {
			notFound()
			return
		}
	}
	// Only ASCII letters fold, as in the hash (WKD draft section 3.1):
	// strings.ToLower would turn U+212A KELVIN SIGN into k.
	local = strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, local)
	if !k.Serve(local, domain) {
		notFound()
		return
	}
	cert, err := k.Keys.Cert(local + "@" + domain)
	if err != nil {
		s.Log.Error("wkd", "err", redact.Err(err))
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Write(cert)
}

// domainFor is the domain a direct-method lookup sent to host is for.
func domainFor(host string, domains []string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, d := range domains {
		if strings.EqualFold(host, d) {
			return strings.ToLower(d)
		}
	}
	if len(domains) == 0 {
		return ""
	}
	return strings.ToLower(domains[0])
}
