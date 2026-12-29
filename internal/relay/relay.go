// Package relay turns a support address into a two-way relay.
//
// A customer writes to support@example.com. The relay forwards the mail to
// the owner's own mailbox with Reply-To set to a reply address that names the
// conversation, such as reply+k3j...@example.com. The owner presses Reply in
// Gmail, Proton, Outlook or Apple Mail. That reply comes back to the relay,
// which checks that the owner really wrote it, removes every trace of the
// owner's mailbox from the header, and sends it to the customer from
// support@example.com with the threading headers the customer's mail app
// expects.
package relay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/mail"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/AlveeeRahman/AliasZero/internal/pgp"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/store"
	"github.com/emersion/go-msgauth/dkim"
)

// Sender delivers a built message. smtpout.Relay implements it.
type Sender interface {
	Send(ctx context.Context, from, rcpt string, raw []byte) error
}

// Rejected is a permanent refusal. The inbound Worker turns it into an SMTP
// rejection, so the sender learns the mail was not delivered.
type Rejected struct{ Reason string }

func (r Rejected) Error() string { return "rejected: " + r.Reason }

// ErrQuota means the relay's own sending cap for the day is reached. The
// server answers 503, so the Worker asks the sending server to try again
// later.
var ErrQuota = errors.New("daily sending limit reached")

// ErrBusy means one customer sent too many messages this hour. It is
// temporary: the server answers 429, so the Worker asks the sending server
// to try again later and the mail is not lost.
var ErrBusy = errors.New("too many messages from this address, try again later")

// ErrInFlight means the same message for the same address is being handled
// right now. The Worker gives up waiting before a slow send can finish, and
// the relay keeps going so the send is recorded, so the sending server's
// retry can arrive while the first send is still under way. The server
// answers 503, the Worker asks for another retry, and that one finds the
// first send recorded instead of sending the mail twice.
var ErrInFlight = errors.New("this message is being handled now, try again later")

// ErrSendingService means the service that sends the relay's mail refused
// the relay itself before any message was offered: a 5xx to the greeting,
// EHLO, STARTTLS, AUTH or MAIL FROM, such as a revoked key or an unverified
// sending domain. That says nothing about the message, so it stays
// temporary: the server answers 503 and the sender's server tries again
// once the setup is fixed, instead of the customer's mail bouncing for good.
var ErrSendingService = errors.New("the sending service refused the relay, try again later")

// Result says what the relay did with a message.
type Result string

const (
	Forwarded Result = "forwarded" // a customer's mail went to the owner
	Replied   Result = "replied"   // the owner's reply went to the customer
	Dropped   Result = "dropped"   // a mail loop or a duplicate delivery was stopped
	// Held (dmarc.go) is mail the DMARC policy kept back for the owner.
)

// Config is how one relay is set up.
type Config struct {
	Domain string // main domain of the support addresses and reply addresses
	// MoreDomains are other domains with support addresses on the same
	// install. A conversation's reply address is on its support address's
	// domain.
	MoreDomains []string
	Aliases     []*mail.Address // support addresses, for example "Example Support <support@example.com>"
	Owners      []string        // owner mailboxes allowed to reply, lower case
	OwnerNames  []string        // extra names of the owner to rewrite in quote lines
	ForwardTo   string          // where customer mail goes, normally Owners[0]
	// Inboxes give single support addresses a mailbox of their own. An
	// address without one uses ForwardTo and Owners. See Inbox.
	Inboxes []Inbox
	// BounceAddress sends an owner's reply or start mail with the envelope
	// sender reply+b.<bounce token>@domain, so a delivery report that comes back
	// is matched to its conversation and passed on to the owner. On when
	// the relay delivers mail itself. A relay service puts its own
	// envelope sender on mail, so its reports come by webhook instead,
	// unless it is one ServiceBounces is for.
	BounceAddress bool
	// ServiceBounces is BounceAddress for a relay service that gives mail a
	// Message-ID of its own and mails each delivery report to the envelope
	// sender it was handed, as Amazon SES does. The report then never quotes
	// an id the relay knows, so the bounce address is what matches it. The
	// service puts its own address in the Return-Path, so the customer never
	// sees that address in mail that goes out through it. See sendReply for how it differs from BounceAddress.
	ServiceBounces bool
	// BackgroundNotes sends the note about an address a delivery event
	// stopped after HandleDeliveryEvent returns, so the provider's webhook
	// request is answered without waiting for the mail. WaitNotes waits for
	// them.
	BackgroundNotes bool
	ReplyPrefix     string // local part prefix of reply addresses, for example "reply+"
	RequireDKIM     bool   // check the owner's DKIM signature (keep on outside tests)
	// AllowUnsignedTo accepts an owner reply whose DKIM signature doesn't
	// cover To, as Outlook.com and Microsoft 365 sign. Anyone holding a
	// recent signed mail of the owner's can then send it to a reply or
	// start address while its Date is in the window.
	AllowUnsignedTo bool
	// RefuseOutlook turns off the Outlook exception. By default a reply
	// whose aligned DKIM signature was made by Microsoft (Outlook.com,
	// Hotmail, Live, MSN or Microsoft 365) is accepted without a signed To,
	// because Microsoft never signs To. Every other provider must sign it.
	RefuseOutlook bool
	// OutlookStart decides what happens to an owner's mail to a start
	// address whose DKIM signature does not cover To, which is every mail
	// from Outlook.com and Microsoft 365. Anyone holding a recent mail of
	// the owner's could send it to a start address they choose, so it is
	// not sent at once. OutlookConfirm (the default, also for "") holds it
	// and mails the owner a note: a reply to the note sends it.
	// OutlookRefuse refuses it.
	OutlookStart string
	// ConfirmDailyLimit caps the confirmation notes the relay sends the
	// owner in 24 hours. Zero means no cap.
	ConfirmDailyLimit int
	// Spam, when set, scores customer mail before it is forwarded.
	// SpamPolicy says what happens to spam. A failed check forwards the
	// mail as if it were clean.
	Spam       SpamChecker
	SpamPolicy SpamPolicy
	// SpamSenderIP passes the sending server's address from Cloudflare's
	// Received line to the scanner, so its IP and SPF rules can run.
	SpamSenderIP bool
	// DMARCPolicy says what happens to customer mail whose From domain
	// failed DMARC. Empty means DMARCLabel.
	DMARCPolicy DMARCPolicy
	// Shield rebuilds customer mail from its harmless parts before it is
	// forwarded (internal/shield). Empty means ShieldOff. ShieldKeepImages
	// leaves pictures that load from the internet.
	Shield           ShieldMode
	ShieldKeepImages bool
	// Clean does the shield's work. It is needed when Shield is not off.
	Clean Cleaner
	// ScanRoom is the command that leads to the scan machine. Empty means
	// there is none.
	ScanRoom    string
	LookupTXT   LookupTXT   // nil uses the system resolver
	LookupCNAME LookupCNAME // nil uses the system resolver

	// LeakPolicy decides what happens when the owner's reply names the
	// owner's own address in its text. Empty means LeakRewrite.
	LeakPolicy LeakPolicy
	// RatePerHour caps new messages from one customer per hour, counted by
	// the From address. Zero means no cap.
	RatePerHour int
	// DomainRatePerHour caps forwarded messages per hour from one sender
	// domain, so many made-up addresses at one domain can't get round
	// RatePerHour. The domain is the one DMARC or SPF proved, see
	// senderKey. Mail that proved no domain is counted by the network it
	// came from instead, with the lower DMARCFailRatePerHour, and all such
	// mail together also stays under DomainRatePerHour. Zero means no cap.
	DomainRatePerHour    int
	DMARCFailRatePerHour int
	// DailySendLimit caps the messages the relay sends in 24 hours, as a
	// brake on abuse and on provider bills. Forwards of customer mail and
	// the owner's replies and starts share this one total, and forwards
	// stop a little short of it (ownerReserve), so strangers can't use up
	// the owner's ability to answer. Mail that proved no domain gets half
	// of the forwards' share (unprovenShare), so it can't use up the day
	// for customers whose domain checks out. Zero means no cap.
	DailySendLimit int
	// SealResults adds the receiving edge's trusted Authentication-Results
	// to each forward in a private field, for a sender that seals it into an
	// ARC set (RFC 8617) and removes the field. Set it only when the sender
	// does that, so the field never leaves the server.
	SealResults bool
	// PlainSender turns off the sender notice: the forward's From then shows
	// only the customer's name, as before. See senderName.
	PlainSender bool
	// ReplyCc keeps the other people a customer wrote to with the
	// conversation, at most maxCc, and sends the owner's replies to them
	// too. See cc.go.
	ReplyCc bool
	// PGP encrypts forwards and replies when set. Nil leaves mail as it is.
	PGP Encryption
	// Safe, when set, keeps a sealed copy of every forward, reply or start
	// whose send failed, and removes it once a retry of the same mail gets
	// through (ALIASZERO_SAFE_COPY).
	Safe SafeCopier
	// EncryptedReplies is refuse or pass: what happens to an owner's reply
	// that is encrypted in a way the relay can't open. Empty means refuse.
	// Such a reply can't be cleaned, and it may name the owner's own key
	// or address, so by default it bounces with a note saying why.
	EncryptedReplies string
}

// Encryption encrypts relayed mail. Each method gets the content headers and
// body of a message and returns the ones to send, with a short note on what
// it did. An error means encryption was wanted and failed: the relay then
// sends the message plain and logs why, so encryption never stops mail.
//
// Open decrypts mail encrypted to the relay's own key, and returns nil when
// the mail is not. Autocrypt gives the Autocrypt header for mail sent as an
// address, or "". Learn keeps a customer's Autocrypt key and returns a note
// for the log. ForCustomer's wanted says the owner's reply arrived
// encrypted; pgp.ErrRefusePlain from it means the reply must not go out.
type Encryption interface {
	ForOwner(to string, h textproto.MIMEHeader, body []byte) (textproto.MIMEHeader, []byte, string, error)
	ForCustomer(ctx context.Context, from, to string, h textproto.MIMEHeader, body []byte, wanted bool) (textproto.MIMEHeader, []byte, string, error)
	Open(h textproto.MIMEHeader, body []byte) (*pgp.Opened, error)
	Autocrypt(addr string) string
	Learn(ctx context.Context, from string, h textproto.MIMEHeader) string
}

// content keeps only the headers that describe a message's body.
func content(h textproto.MIMEHeader) textproto.MIMEHeader {
	out := textproto.MIMEHeader{}
	for _, k := range append(contentHeaders, "Content-Disposition") {
		if v := h.Values(k); len(v) > 0 {
			out[k] = append([]string(nil), v...)
		}
	}
	return out
}

// Relay handles inbound mail.
type Relay struct {
	cfg   Config
	store *store.Store
	send  Sender
	log   *slog.Logger
	now   func() time.Time

	// listWarned is set once Spamhaus's refusal has been logged.
	listWarned atomic.Bool
	mu         sync.Mutex
	busy       map[string]bool // messages being handled now, by recipient and dedupe key

	dirMu sync.Mutex
	dir   directory // domains and support addresses added in the database

	notes  sync.WaitGroup // notes sent in the background (Config.BackgroundNotes)
	noteMu sync.Mutex     // one note at a time, for the daily limit

	// ownerMu guards the daily count of NoteOwner notes and notesShut. It
	// is not noteMu, which is held for a whole send, so a caller of
	// NoteOwner never waits for another note to go out.
	ownerMu   sync.Mutex
	notesShut bool // WaitNotes was called, so NoteOwner starts no more sends

	shieldMu   sync.Mutex
	roomWait   time.Time // no visit to the scan room before this, after it failed
	keepWarned time.Time // when the full keep folder was last logged
}

// New makes a relay.
func New(cfg Config, st *store.Store, send Sender, log *slog.Logger) *Relay {
	if log == nil {
		log = slog.Default()
	}
	return &Relay{cfg: cfg, store: st, send: send, log: log, now: time.Now, busy: map[string]bool{}}
}

// begin marks key as being handled. It reports false when it already is.
func (r *Relay) begin(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy[key] {
		return false
	}
	r.busy[key] = true
	return true
}

func (r *Relay) end(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.busy, key)
}

var tokenEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// asciiOnly reports whether v holds only ASCII bytes.
func asciiOnly(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] >= 0x80 {
			return false
		}
	}
	return true
}

// newToken is 100 random bits in lower-case base32, because mail systems may
// change the case of a local part.
func newToken() string {
	b := make([]byte, 13)
	_, _ = rand.Read(b)
	return tokenEnc.EncodeToString(b)[:20]
}

// IsReplyLocal reports whether local is a reply address local part: the
// prefix and a token of the shape newToken makes. It does not say whether
// the conversation exists.
func IsReplyLocal(prefix, local string) bool {
	t, ok := strings.CutPrefix(local, prefix)
	if !ok || len(t) != 20 {
		return false
	}
	for _, c := range t {
		if !('a' <= c && c <= 'z' || '2' <= c && c <= '7') {
			return false
		}
	}
	return true
}

// replyAddress is a conversation's reply address, on the domain of its
// support address.
func (r *Relay) replyAddress(token, alias string) string {
	return r.cfg.ReplyPrefix + token + "@" + r.domainOf(alias)
}

// Event kinds counted in the store.
const (
	eventInbound      = "inbound"            // a customer's message that was forwarded, keyed by customer
	eventSent         = "sent"               // a forward of customer mail to the owner
	eventOwnerSent    = "owner-sent"         // an owner's reply or start that went to a customer
	eventConfirmNote  = "confirm-note"       // a note asking the owner to confirm a held start
	eventDomain       = "inbound-domain"     // a forwarded message, keyed by the envelope sender's domain
	eventDMARCFail    = "inbound-dmarc-fail" // a forwarded message that proved no domain, keyed by its network
	eventUnproven     = "inbound-unproven"   // a forwarded message that proved no domain, one count for all
	eventSentUnproven = "sent-unproven"      // a forward of mail that proved no domain, for the daily share
	eventSentDomain   = "sent-domain"        // a forward, by the registrable domain the mail proved, for the daily share
	eventSentReserve  = "sent-reserve"       // a forward counted against the open-conversation reserve, by conversation
)

// ownerReserve is the share of the daily cap kept for the owner's replies
// and starts: forwards of customer mail stop that far below the cap, so a
// flood of mail from strangers can't use up the owner's ability to answer.
// A cap under 5 keeps no reserve.
func ownerReserve(limit int) int { return limit / 5 }

// unprovenShare is how many forwards of mail that proved no domain fit in a
// day: half of the forwards' share, rounded up so a tiny cap still lets one
// through. A sender who makes up a new domain for every message can then
// use up only this half, and customers whose domain checks out keep the
// rest.
func unprovenShare(limit int) int { return (limit - ownerReserve(limit) + 1) / 2 }

// domainShare is how many forwards of mail from one registrable domain fit
// in a day: half of the forwards' share, like unprovenShare. One sender with
// one domain, however many subdomains it makes up, then leaves the other
// half to everyone else.
func domainShare(limit int) int { return (limit - ownerReserve(limit) + 1) / 2 }

// openReserve is the part of the forwards' share kept for customers already
// in a conversation: mail that starts one stops that far below the
// forwards' share, as forwards stop ownerReserve below the cap. However many
// new senders write, the people the owner is talking with still get
// through. A forwards' share under 10 keeps no reserve.
func openReserve(limit int) int {
	if share := limit - ownerReserve(limit); share >= 10 {
		return share / 5
	}
	return 0
}

// underForwardShares reports whether one more forward fits the daily parts
// of the forward share: the one for the registrable domain the mail proved
// (org, "" for unproven mail, which has its own part), and, for mail that
// starts a conversation, the forwards' share less openReserve. Like the cap
// it is temporary, and the owner gets one note a day.
//
// Once the share for new conversations is used up, the rest is the
// reserve for conversations already open. Anyone can make up a
// conversation of their own and cite ids that continue it, so only mail
// that answers an id the relay itself made for that conversation (a reply
// the owner sent, or the forward the owner got) can use all of the
// reserve: only the customer the owner is talking with sees those ids.
// Other follow-ups get half of it. And one conversation takes at most a
// quarter of the reserve a day, so one customer can't use it all up. Mail
// that proves its From (fromProven) and mail that doesn't each have a
// quarter of their own in a conversation: anyone can write as the
// customer and cite made-up ids, which continue the customer's latest
// conversation, so forged follow-ups must not use up the quarter the
// customer's own mail needs. reserveKey names the quarter, see
// reserveIndex. inReserve reports that this forward is counted against
// the reserve.
func (r *Relay) underForwardShares(ctx context.Context, alias *mail.Address, org, reserveKey string, newThread, answered bool) (inReserve bool, err error) {
	limit := r.cfg.DailySendLimit
	if limit <= 0 {
		return false, nil
	}
	since := r.now().Add(-24 * time.Hour)
	if org != "" {
		n, err := r.store.CountEvents(ctx, eventSentDomain, r.store.Index("sent-domain", org), since)
		if err != nil {
			return false, err
		}
		if share := domainShare(limit); n >= share {
			r.log.Warn("daily share for one sender domain reached", "share", share, "sent", n)
			r.noteLimit(ctx, alias, eventSentDomain)
			return false, ErrQuota
		}
	}
	keep := openReserve(limit)
	if keep <= 0 {
		return false, nil
	}
	n, err := r.store.CountEvents(ctx, eventSent, "", since)
	if err != nil {
		return false, err
	}
	stop := limit - ownerReserve(limit) - keep
	if n < stop {
		return false, nil
	}
	if newThread {
		r.log.Warn("daily share for new conversations reached", "share", stop, "sent", n)
		r.noteLimit(ctx, alias, eventSentDomain)
		return false, ErrQuota
	}
	if !answered && n >= stop+keep/2 {
		r.log.Warn("daily share for unanswered conversations reached", "share", stop+keep/2, "sent", n)
		r.noteLimit(ctx, alias, eventSentDomain)
		return false, ErrQuota
	}
	used, err := r.store.CountEvents(ctx, eventSentReserve, reserveKey, since)
	if err != nil {
		return false, err
	}
	if per := max(1, keep/4); used >= per {
		r.log.Warn("daily share for one conversation reached", "share", per, "sent", used)
		r.noteLimit(ctx, alias, eventSentDomain)
		return false, ErrQuota
	}
	return true, nil
}

// reserveIndex is the key a conversation's quarter of the reserve is
// counted under: one for mail that proved its From, one for mail that
// didn't. The second keeps the key used before the two were split, so
// counts from before an upgrade fall on the side forgers use.
func (r *Relay) reserveIndex(token string, proven bool) string {
	if proven {
		return r.store.Index("sent-reserve-proven", token)
	}
	return r.store.Index("sent-reserve", token)
}

// fromProven reports whether the receiving edge proved the From domain:
// DMARC passed for it, or a DKIM signature passed whose domain aligns with
// it (relaxed alignment, RFC 7489 section 3.1.1). Either way the mail came
// from the domain the owner sees, not from someone writing as a customer.
func fromProven(msg *Message) bool {
	if dmarcPassed(msg) {
		return true
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		return false
	}
	fd := asciiDomain(domainOf(from.Address))
	if fd == "" {
		return false
	}
	for _, d := range edgeDKIMPasses(msg) {
		if d = asciiDomain(domainOf(d)); d != "" && registrable(d) == registrable(fd) {
			return true
		}
	}
	return false
}

// edgeDKIMPasses is the signing domain of each dkim=pass in the receiving
// edge's own Authentication-Results, read like edgeResult: only the topmost
// field, and nothing when another field claims the edge's authserv-id. The
// domain is header.d, or the domain of header.i.
func edgeDKIMPasses(msg *Message) []string {
	vals := msg.Header.Values("Authentication-Results")
	if len(vals) == 0 || authServID(vals[0]) != cloudflareAuthServ {
		return nil
	}
	for _, v := range vals[1:] {
		if authServID(v) == cloudflareAuthServ {
			return nil
		}
	}
	var out []string
	for _, p := range resinfos(strings.ToLower(vals[0]))[1:] {
		v, ok := strings.CutPrefix(strings.TrimSpace(p), "dkim=")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 || f[0] != "pass" {
			continue
		}
		d, i := "", ""
		for _, w := range f[1:] {
			if pv, ok := strings.CutPrefix(w, "header.d="); ok {
				d = strings.Trim(pv, `"`)
			} else if pv, ok := strings.CutPrefix(w, "header.i="); ok {
				i = strings.Trim(pv, `"`)
			}
		}
		if d == "" {
			d = i
		}
		if d != "" {
			out = append(out, d)
		}
		if len(out) >= maxSignatures {
			break
		}
	}
	return out
}

// answersRelayID reports whether msg cites an id the relay made for the
// conversation token: the id a reply or start of the owner went out with,
// or a forward's own id. Strangers never see these, see RelayMadeThread.
func (r *Relay) answersRelayID(ctx context.Context, msg *Message, token string) bool {
	ids := append(MessageIDs(msg.Header.Get("In-Reply-To")), reverse(MessageIDs(msg.Header.Get("References")))...)
	if len(ids) > maxThreadIDs {
		ids = ids[:maxThreadIDs]
	}
	for _, id := range ids {
		if t, err := r.store.RelayMadeThread(ctx, id); err == nil && t == token {
			return true
		}
	}
	return false
}

// underDailyLimit reports whether one more send of this kind (eventSent or
// eventOwnerSent) fits in the daily cap. The cap is one total shared by
// forwards and the owner's replies and starts, so the relay never sends
// more in 24 hours than the cap, whatever the mix. Forwards stop at the cap
// less ownerReserve. When a send doesn't fit, the owner of the support
// address gets one note saying so, so a held message is never a silent
// delay.
func (r *Relay) underDailyLimit(ctx context.Context, kind string, alias *mail.Address) error {
	limit := r.cfg.DailySendLimit
	if limit <= 0 {
		return nil
	}
	since := r.now().Add(-24 * time.Hour)
	unproven := kind == eventSentUnproven
	if unproven {
		kind = eventSent
	}
	total := 0
	for _, k := range []string{eventSent, eventOwnerSent} {
		n, err := r.store.CountEvents(ctx, k, "", since)
		if err != nil {
			return err
		}
		total += n
	}
	capFor := limit
	if kind == eventSent {
		capFor = limit - ownerReserve(limit)
	}
	if total >= capFor {
		r.log.Warn("daily sending limit reached", "kind", kind, "limit", limit, "sent", total)
		r.noteLimit(ctx, alias, kind)
		return ErrQuota
	}
	if unproven {
		n, err := r.store.CountEvents(ctx, eventSentUnproven, "", since)
		if err != nil {
			return err
		}
		if share := unprovenShare(limit); n >= share {
			r.log.Warn("daily share for unproven mail reached", "share", share, "sent", n)
			r.noteLimit(ctx, alias, eventSentUnproven)
			return ErrQuota
		}
	}
	return nil
}

func (r *Relay) sent(ctx context.Context, kind string) {
	if err := r.store.AddEvent(ctx, kind, ""); err != nil {
		r.log.Error("count send", "err", redact.Err(err))
	}
}

// sendFailed turns a failed send into the error Handle returns. A permanent
// refusal from the SMTP provider (a 5xx reply) becomes Rejected with the
// provider's reason, so the sender gets a bounce instead of retrying for
// days. Anything else stays temporary. toOwner is set for the bounce of an
// owner's reply or start, which may carry the provider's text with
// addresses masked. A customer's bounce carries only the status codes,
// because the provider's text could name the owner's mailbox.
func sendFailed(what string, err error, toOwner bool) error {
	var sf interface{ SendingServiceFault() bool }
	if errors.As(err, &sf) && sf.SendingServiceFault() {
		return fmt.Errorf("%s: %w: %s", what, ErrSendingService, redact.Err(err))
	}
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 {
		reason := fmt.Sprintf("the mail provider refused the message: %d", te.Code)
		if toOwner {
			reason += " " + redact.Text(te.Msg)
		} else if f := strings.Fields(te.Msg); len(f) > 0 && enhancedStatus(f[0]) {
			reason += " " + f[0]
		} else if strings.Contains(strings.ToLower(te.Msg), "illegal filename") {
			// Amazon SES: "554 Transaction failed: Illegal filename 'x.exe'."
			reason += ", because it does not take the file type of an attachment"
		}
		return Rejected{reason}
	}
	return fmt.Errorf("%s: %s", what, redact.Err(err))
}

// enhancedStatus reports whether s looks like an RFC 3463 status code such
// as 5.1.1.
func enhancedStatus(s string) bool {
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return false
	}
	for _, x := range p {
		if x == "" || len(x) > 3 || strings.Trim(x, "0123456789") != "" {
			return false
		}
	}
	return true
}

// rawKey is the dedupe key of a message without a Message-ID.
func rawKey(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Handle processes one message that arrived from envelope sender from for
// envelope recipient rcpt. The server has checked both against the Worker's
// signature.
func (r *Relay) Handle(ctx context.Context, from, rcpt string, raw []byte) (Result, error) {
	res, err := r.handle(ctx, from, rcpt, raw)
	if errors.Is(err, ErrSendingService) {
		r.log.Error("the sending service refused the relay", "err", redact.Err(err))
		r.noteSendingService(ctx, strings.ToLower(strings.TrimSpace(rcpt)))
	}
	return res, err
}

func (r *Relay) handle(ctx context.Context, from, rcpt string, raw []byte) (Result, error) {
	rcpt = lowerAddr(strings.TrimSpace(rcpt))
	r.refresh(ctx)
	local, domain, ok := strings.Cut(rcpt, "@")
	if !ok || !r.ourDomain(domain) {
		return "", Rejected{"unknown recipient"}
	}
	msg, err := Parse(raw)
	if err != nil {
		return "", Rejected{"malformed message"}
	}
	key := firstID(msg.Header.Get("Message-Id"))
	if key == "" {
		key = rawKey(raw)
	}
	key = rcpt + " " + key
	if !r.begin(key) {
		r.log.Info("retry of a message still being handled", "to", redact.Email(rcpt))
		return "", ErrInFlight
	}
	defer r.end(key)
	// The safe copy is kept or removed while the key is still held, so a
	// retry of the same mail can't slip in between.
	res, err := r.route(ctx, from, rcpt, local, domain, msg, raw)
	r.keepSafe(ctx, from, rcpt, msg, raw, safeKey(key, from, msg), res, err)
	return res, err
}

// route hands a message to the part of the relay its recipient names.
func (r *Relay) route(ctx context.Context, from, rcpt, local, domain string, msg *Message, raw []byte) (Result, error) {
	if token, ok := strings.CutPrefix(local, strings.ToLower(r.cfg.ReplyPrefix)); ok {
		if confirm, ok := strings.CutPrefix(token, ConfirmMarker); ok {
			return r.ownerConfirm(ctx, rcpt, confirm, msg, raw)
		}
		if release, ok := strings.CutPrefix(token, ReleaseMarker); ok {
			return r.ownerRelease(ctx, rcpt, release, msg, raw)
		}
		if spec, ok := strings.CutPrefix(token, StartMarker); ok {
			return r.ownerStart(ctx, rcpt, spec, msg, raw)
		}
		if b, ok := strings.CutPrefix(token, BounceMarker); ok {
			return r.bounceTo(ctx, from, b, msg, raw)
		}
		return r.ownerReply(ctx, rcpt, token, domain, msg, raw)
	}
	for _, a := range r.aliases() {
		if sameAddr(a.Address, rcpt) {
			if r.subjectStartFor(msg) {
				res, err := r.subjectStart(ctx, a, rcpt, msg, raw)
				if !errors.Is(err, errNotOwnerStart) {
					return res, err
				}
			}
			return r.customerMail(ctx, a, from, msg, raw)
		}
	}
	return "", Rejected{"unknown recipient"}
}

// plainAddress reports whether an address is safe to use as an SMTP envelope
// recipient. Go unquotes a quoted local part, so "a> ORCPT=x"@b.example comes
// back as a> ORCPT=x@b.example, which net/smtp would write into RCPT TO as is
// and so send the reply to an address nobody sees in the thread.
//
// A hidden rune anywhere refuses the address, with one exception: ZWNJ and
// ZWJ in the domain. IDNA2008 allows them in a U-label under the CONTEXTJ
// rules (RFC 5892 appendix A.1 and A.2), which Persian and Indic names need.
// They are taken there only when the IDNA Lookup profile, which applies
// those rules (RFC 5891 section 5), accepts the whole domain. The local part
// gets no such exception.
func plainAddress(addr string) bool {
	if strings.Count(addr, "@") != 1 || strings.ContainsAny(addr, "<>\"\\ \t\r\n,;:()[]") {
		return false
	}
	at := strings.LastIndexByte(addr, '@')
	local, domain := addr[:at], addr[at+1:]
	if strings.ContainsFunc(local, hiddenRune) {
		return false
	}
	joiner := func(r rune) bool { return r == '\u200c' || r == '\u200d' }
	if strings.ContainsFunc(domain, func(r rune) bool { return hiddenRune(r) && !joiner(r) }) {
		return false
	}
	if strings.ContainsFunc(domain, joiner) {
		_, err := idna.Lookup.ToASCII(domain)
		return err == nil
	}
	return true
}

// hiddenRune reports a rune that has no place in an address the owner reads:
// format characters such as bidi overrides and zero width spaces, controls,
// line and paragraph separators and spaces other than ASCII. An address that
// holds one could read as another next to the real one (Unicode TR #36
// sections 2.4, 2.5 and 2.9.2), so it is not taken as an address at all.
func hiddenRune(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Cc, unicode.Zl, unicode.Zp, unicode.Zs)
}

func (r *Relay) isOurs(addr string) bool {
	i := strings.LastIndexByte(addr, '@')
	return i >= 0 && r.ourDomain(addr[i+1:])
}

// siteMailer reports whether mail From our own domain was written by the
// website's own form mailer and not by the relay or by someone forging our
// domain. It must name an outside visitor in Reply-To, carry none of the
// headers the relay puts on a forward, come from an address the relay never
// writes Reply-To for (no reply, start or confirm address, no owner
// mailbox), and prove it was sent for our domain: Cloudflare's own
// Authentication-Results header says DMARC pass, or a valid DKIM signature
// aligned with our domain signs From.
//
// A support address is allowed as From. A shop such as Shopify can send its
// contact form from the support address itself, with the visitor in
// Reply-To. The relay never sends a support address with an outside
// Reply-To, and a returned copy of its own mail is dropped by its
// Message-ID, so this does not open a loop. The reason is logged when the
// mail is refused.
func (r *Relay) siteMailer(from string, msg *Message, raw []byte, customer *mail.Address) (bool, string) {
	if customer == nil || r.isOurs(customer.Address) {
		return false, "no outside Reply-To"
	}
	if msg.Header.Get("X-AliasZero-From") != "" || msg.Header.Get("X-AliasZero-To") != "" {
		return false, "carries relay headers"
	}
	// A header added on top of a signed mail is not covered by the
	// signature, which signs the bottom copy. With every header read once,
	// what the signature covers is what the relay reads.
	if msg.Incomplete || len(msg.Header.Values("From")) != 1 {
		return false, "broken or repeated From"
	}
	for _, k := range singleHeaders {
		if len(msg.Header.Values(k)) > 1 {
			return false, "repeated " + k
		}
	}
	local, _, _ := strings.Cut(asciiLower(from), "@")
	if p := asciiLower(r.cfg.ReplyPrefix); p != "" && strings.HasPrefix(local, p) {
		return false, "reply address"
	}
	if r.isOwner(from) || sameAddr(r.cfg.ForwardTo, from) {
		return false, "owner mailbox"
	}
	if dmarcFailed(msg) {
		return false, "DMARC failed"
	}
	if dmarcPassed(msg) {
		return true, ""
	}
	if _, err := verifyOwner(raw, r.domainOf(from), r.cfg.LookupTXT); err != nil {
		return false, "not signed for our domain"
	}
	return true, ""
}

// seenAt reports whether a customer's message was already forwarded: under
// its key, or under the key 2.2.2 and older wrote (support address and
// Message-ID), so a delivery retried across an upgrade is not forwarded
// twice. That older key is never written again. The bare Message-ID is no
// longer looked up for a customer's own id: it matched any earlier mail
// that carried the same id, from anyone. An id the relay made itself
// (NewMessageID) still is, so the relay's own answer that comes back, with
// anything added on top, is known again and not forwarded.
func (r *Relay) seenAt(ctx context.Context, dedupe, legacy, msgID string) (bool, error) {
	keys := []string{dedupe, legacy}
	if r.ownMessageID(msgID) {
		keys = append(keys, msgID)
	}
	for _, k := range keys {
		if _, _, err := r.store.Lookup(ctx, k); err == nil {
			return true, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
	}
	return false, nil
}

// ownMessageID reports whether id has the form NewMessageID gives it: 32
// hex digits at one of the relay's domains.
func (r *Relay) ownMessageID(id string) bool {
	id = strings.Trim(id, "<>")
	at := strings.LastIndexByte(id, '@')
	if at != 32 || !r.ourDomain(id[at+1:]) {
		return false
	}
	_, err := hex.DecodeString(id[:at])
	return err == nil
}

// contentKey ties a delivery to its envelope sender, its From address, the
// headers the owner sees, its authentication results and its body, for the
// dedupe key.
func contentKey(envFrom, from string, msg *Message) string {
	h := sha256.New()
	h.Write([]byte(asciiLower(strings.Trim(strings.TrimSpace(envFrom), "<>")) + "\n" + addrKey(from) + "\n"))
	// The headers that change what the owner sees and where an answer goes.
	// A copy with another Subject, Reply-To or Cc is another mail.
	for _, k := range []string{"From", "Reply-To", "To", "Cc", "Subject"} {
		for _, v := range msg.Header.Values(k) {
			h.Write([]byte(k + ":" + strings.TrimSpace(v) + "\n"))
		}
	}
	// How the mail proved its sender: a copy without the DKIM signature, or
	// one that failed DMARC, never stands for the signed mail.
	for _, m := range []string{"dkim", "dmarc"} {
		v, d := edgeResult(msg, m, "header.d")
		h.Write([]byte(m + "=" + v + " " + d + "\n"))
	}
	h.Write(msg.Body)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// customerMail forwards a customer's message to the owner. envFrom is the
// envelope sender.
func (r *Relay) customerMail(ctx context.Context, alias *mail.Address, envFrom string, msg *Message, raw []byte) (Result, error) {
	// A bounce or a read receipt, for example when a forward to the owner
	// failed, comes back to the support address. Forwarded with our own
	// sender, its bounce would come back again, so it is dropped without a
	// bounce (RFC 5321 section 4.5.5). Other automatic mail is forwarded:
	// real support mail must never be lost.
	// A report on an owner's reply that came back to the support address,
	// because the receiving server ignored the envelope sender, is matched
	// by the Message-ID it quotes and passed on to the owner.
	if aReport(envFrom, msg) {
		if tok := r.reportThread(ctx, msg); tok != "" {
			return r.ownerBounce(ctx, "", tok, "", msg, raw)
		}
		r.warnOwnMailbox(ctx, msg)
	}
	if deliveryReport(msg) {
		r.log.Info("delivery or read report dropped", "alias", alias.Address)
		return Dropped, nil
	}
	if err := r.aliasDisabled(ctx, alias); err != nil {
		return "", err
	}
	// A header line the reader could not parse hides the lines after it,
	// such as a second From, from every check below, while the receiving
	// edge may have read them. Such mail is refused, not decided on in part.
	if msg.Incomplete {
		return "", Rejected{"malformed header"}
	}
	// RFC 5321 section 6.3: stop a loop. The count goes on in the forward's
	// hop header, so two forwarders pointed at each other also stop.
	hopCount := hops(msg)
	if hopCount > maxHops {
		r.log.Warn("loop stopped", "alias", alias.Address, "hops", hopCount)
		return "", Rejected{"too many hops, possible mail loop"}
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil || !plainAddress(from.Address) {
		return "", Rejected{"no valid From address"}
	}
	// Answers go to Reply-To when the customer set one. A Reply-To that
	// names an owner mailbox, or reads like one, is ignored, as for Cc: the
	// support answers would go to the owner's private mailbox.
	customer := from
	if rt, err := mail.ParseAddress(msg.Header.Get("Reply-To")); err == nil && plainAddress(rt.Address) && !r.isOurs(rt.Address) {
		if r.privateLookAlike(rt.Address) {
			r.log.Info("Reply-To naming an owner mailbox ignored", "alias", alias.Address)
		} else {
			customer = rt
		}
	}
	if hit, err := r.senderBlocked(ctx, alias, from.Address, customer.Address, strings.Trim(strings.TrimSpace(envFrom), "<>")); err != nil || hit {
		if err != nil {
			return "", err
		}
		return Dropped, nil
	}
	// Mail from our own domain is a loop: the forward or a reply came back,
	// or someone forged our domain. The one exception is the website's own
	// form mailer, such as wordpress@ or a shop sending as the support
	// address, which writes From our domain with the visitor in Reply-To and
	// is authenticated for our domain. Dropping it would lose real support
	// mail.
	if r.isOurs(from.Address) {
		if ok, why := r.siteMailer(from.Address, msg, raw, customer); !ok {
			r.log.Warn("loop stopped", "from", redact.Email(from.Address), "reason", why)
			return Dropped, nil
		}
		r.log.Info("site form mail forwarded", "from", redact.Email(from.Address))
	}
	// Mail from the null sender that is no report can't be forwarded with a
	// sender of its own (RFC 5321 section 4.5.5 forbids answering it), and
	// dropping it would lose it without a word. It is refused during the
	// session, so the sending server, not the relay, tells whoever sent it.
	// A loop from our own domain was dropped quietly above: refusing it
	// would only make one more mail.
	if e := strings.TrimSpace(envFrom); e == "" || e == "<>" {
		r.log.Info("mail with an empty envelope sender refused", "alias", alias.Address)
		return "", Rejected{"mail from the null sender is accepted only as a delivery report"}
	}
	// The same for a mailer daemon's mail that is no report: forwarding it
	// could loop with the daemon's own answers.
	if local, _, _ := strings.Cut(asciiLower(from.Address), "@"); local == "mailer-daemon" || local == "postmaster" {
		r.log.Info("mail from a mailer daemon refused", "alias", alias.Address)
		return "", Rejected{"mail from a mailer daemon is accepted only as a delivery report"}
	}
	// RFC 5322 section 3.6 allows exactly one From. With two, the edge may
	// check one and a reader see the other, so the domain the limits and
	// the reply go by could not be told for sure. Mail From our own
	// domain was handled above, where a loop is dropped quietly.
	if len(msg.Header.Values("From")) != 1 {
		return "", Rejected{"more than one From header"}
	}

	// A message without a Message-ID is known again by the hash of the
	// whole message, as the owner paths do.
	msgID := firstID(msg.Header.Get("Message-Id"))
	plain := msgID
	if plain == "" {
		plain = rawKey(raw)
	}
	// One message sent to two support addresses is two deliveries, and each
	// address's owner gets it, so the key holds the support address too. A
	// Message-ID is only the sender's word (RFC 5322 section 3.6.4), and
	// anyone who learns a customer's can write it on a mail of their own, so
	// the key also holds who sent the mail, the headers that decide what the
	// owner sees and where an answer goes, how the mail proved its sender
	// and a hash of its body. A retried delivery has all of them the same
	// and is still known again.
	dedupe := strings.ToLower(alias.Address) + " " + plain + " " + contentKey(envFrom, from.Address, msg)
	legacy := strings.ToLower(alias.Address) + " " + plain
	if original(ctx) {
		// The clean copy went out under the usual key. The original the
		// owner asked for is a delivery of its own, so the mail's plain id,
		// which the clean copy recorded, does not make it a duplicate.
		dedupe += " original"
		legacy += " original"
	}
	if dup, err := r.seenAt(ctx, dedupe, legacy, msgID); err != nil {
		return "", err
	} else if dup {
		// The same message again, for example a retried delivery. It was
		// forwarded the first time.
		r.log.Info("duplicate delivery ignored", "alias", alias.Address)
		return Dropped, nil
	}
	// The hourly limits are temporary, and only forwarded or held messages
	// count, so retries of one message during an outage never use them up.
	// The count goes by the From address: a Reply-To is the sender's own
	// choice and costs nothing to change on every message. They come before
	// the holds, so a sender can't fill the quarantine faster than it could
	// get mail forwarded.
	customerKey := r.store.CustomerKey(from.Address)
	if r.cfg.RatePerHour > 0 {
		n, err := r.store.CountEvents(ctx, eventInbound, customerKey, r.now().Add(-time.Hour))
		if err != nil {
			return "", err
		}
		if n >= r.cfg.RatePerHour {
			r.log.Warn("customer over hourly limit", "customer", redact.Email(from.Address), "limit", r.cfg.RatePerHour)
			return "", ErrBusy
		}
	}
	domainKey, org, unproven := r.senderKey(msg, envFrom, from.Address)
	if err := r.underDomainLimit(ctx, domainKey, unproven); err != nil {
		return "", err
	}
	if res, err := r.aliasPaused(ctx, alias, envFrom, from, raw, dedupe); res != "" || err != nil {
		r.countHeld(ctx, res, customerKey, domainKey, unproven)
		return res, err
	}
	if res, err := r.dmarcPolicy(ctx, alias, envFrom, from, msg, raw, dedupe); res != "" || err != nil {
		r.countHeld(ctx, res, customerKey, domainKey, unproven)
		return res, err
	}
	if msgID == "" || shortID(msgID) == "" {
		// Gmail asks for a valid Message-ID on every message, and Build
		// leaves out one too long to write, so a fresh one stands in.
		msgID = NewMessageID(r.domainOf(alias.Address))
	}
	sentKind := eventSent
	if unproven {
		sentKind = eventSentUnproven
	}
	if err := r.underDailyLimit(ctx, sentKind, alias); err != nil {
		return "", err
	}
	verdict, err := r.checkSpam(ctx, msg, envFrom, alias.Address, raw)
	if err != nil {
		return "", err
	}
	token, err := r.findThread(ctx, msg)
	if err != nil {
		return "", err
	}
	if token != "" {
		// A conversation of an address with other mailboxes is not
		// continued, so mail to one address never reaches the mailboxes of
		// another.
		if t, err := r.store.Thread(ctx, token); err != nil || !r.member(ctx, token, t.CustomerAddr, customer.Address) || t.Status != store.StatusOpen ||
			r.groupFor(aliasAddress(t.Alias)).key != r.groupFor(alias.Address).key {
			token = "" // someone else's thread, another inbox's, or a closed one: start fresh
		}
	}
	// An answer whose ids are all unknown, for example because the SMTP
	// provider gave our message an id of its own, continues the customer's
	// latest conversation. A fresh message without references starts a new one.
	if token == "" && (msg.Header.Get("In-Reply-To") != "" || msg.Header.Get("References") != "") {
		t, err := r.store.LatestThread(ctx, alias.String(), customer.Address)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		token = t
	}
	// Anyone can write as a customer and cite a made-up id, which
	// continues the customer's latest conversation. When mail from this
	// From proved itself in that conversation before (fromProven), mail
	// that proves nothing is not put among it as if from the same person:
	// a receiver may treat mail that fails DMARC as local policy says (RFC
	// 9989 section 5.4), and Gmail shows "This message may not have been
	// sent by" on mail from a Gmail address that lacks Gmail's own proof.
	// It is still forwarded, so a real customer writing through a path that
	// breaks the signature loses nothing: it goes in a conversation of its
	// own (apart), named as such, with no ids that thread it under the
	// proven mail, and its answers go only to the From it claims. It counts
	// against the first conversation's unproven quarter, as before.
	proven := fromProven(msg)
	apart := false
	if token != "" && !proven {
		if apart, err = r.store.ProvenSender(ctx, token, from.Address); err != nil {
			return "", err
		}
	}
	newThread := token == ""
	answered := !newThread && !apart && r.answersRelayID(ctx, msg, token)
	reserveKey := r.reserveIndex(token, proven)
	inReserve, err := r.underForwardShares(ctx, alias, org, reserveKey, newThread, answered)
	if err != nil {
		return "", err
	}
	if apart {
		r.log.Info("unproven mail from a sender proven in its conversation kept apart", "thread", redact.Token(token))
		token, newThread, customer = "", true, from
	}
	if newThread {
		token = newToken()
	}

	date, err := mail.ParseDate(msg.Header.Get("Date"))
	if err != nil {
		date = r.now()
	}
	inbox := r.groupFor(alias.Address).forwardTo
	// The forward is a new message, so it gets a Message-ID of our own
	// (RFC 5322 section 3.6.4). Reusing the customer's id made a mailbox that
	// already held that id, for example the same mail sent to two support
	// addresses of one owner, drop the second copy. The customer's id goes
	// last in References, so the owner's mail app threads the forward and the
	// owner's reply still answers the id the customer knows.
	// From and Reply-To are both the conversation's reply address, like a
	// reverse alias: Reply, Reply all and a mail app that ignores Reply-To
	// all answer the relay, never the customer directly. The display name
	// says the answer goes through the support address.
	// With ReplyCc the conversation keeps the others the customer wrote to,
	// and the forward names everyone the owner's reply will reach besides
	// the sender.
	threadCustomer := customer.Address
	var others []string
	if r.cfg.ReplyCc && !newThread {
		t, err := r.store.Thread(ctx, token)
		if err != nil {
			return "", err
		}
		threadCustomer = t.CustomerAddr
		if !sameAddr(threadCustomer, customer.Address) {
			others = append(others, lowerAddr(threadCustomer))
		}
		kept, err := r.store.ThreadCc(ctx, token)
		if err != nil {
			return "", err
		}
		for _, a := range kept {
			if !sameAddr(a, customer.Address) {
				others = append(others, a)
			}
		}
	}
	newCc := r.ccCandidates(msg, append([]string{threadCustomer, customer.Address}, others...)...)
	for _, a := range newCc {
		if len(others) >= maxCc {
			break
		}
		others = append(others, a)
	}
	shown := r.senderName(from, customer, msg, apart)
	if len(others) > 0 {
		shown += ", " + alsoTo(others)
	}
	shown += " via " + aliasName(alias)
	forwardID := NewMessageID(r.domainOf(alias.Address))
	refs := MessageIDs(msg.Header.Get("References"))
	inReplyTo := msg.Header.Get("In-Reply-To")
	if apart {
		refs, inReplyTo = nil, ""
	}
	if !newThread {
		refs = r.ownerIDs(ctx, token, refs)
	}
	if !slices.Contains(refs, msgID) {
		refs = append(refs, msgID)
	}
	if !newThread {
		if ids := r.ownerIDs(ctx, token, MessageIDs(inReplyTo)); len(ids) > 0 {
			inReplyTo = strings.Join(ids, " ")
		}
	}
	out := Outgoing{
		From:       &mail.Address{Name: shown, Address: r.replyAddress(token, alias.Address)},
		To:         &mail.Address{Address: inbox},
		ReplyTo:    &mail.Address{Name: shown, Address: r.replyAddress(token, alias.Address)},
		Subject:    msg.Header.Get("Subject"),
		Date:       date,
		MessageID:  forwardID,
		InReplyTo:  inReplyTo,
		References: refs,
		Extra: [][2]string{
			{"X-AliasZero-From", displayAddress(customer.Address)},
			{"X-AliasZero-To", alias.Address},
			{hopHeader, strconv.Itoa(hopCount)},
		},
	}
	src := msg
	var sh *shape
	if r.cfg.PGP == nil {
		h, b, s, err := r.shield(ctx, alias, envFrom, from, customer, msg, content(msg.Header), msg.Body, raw, dedupe, &out)
		if err != nil {
			return "", err
		}
		src, sh = &Message{Header: h, Body: b}, s
	}
	if r.cfg.PGP != nil {
		ch, cb := content(msg.Header), msg.Body
		opened := false
		if o, err := r.cfg.PGP.Open(ch, cb); err != nil {
			r.log.Warn("mail encrypted to the relay key not opened", "thread", redact.Token(token), "why", redact.Err(err))
		} else if o != nil {
			ch, cb, opened = o.Header, o.Body, true
			if hiddenSubject(out.Subject) && o.Subject != "" {
				out.Subject = mime.QEncoding.Encode("utf-8", o.Subject)
			}
		}
		// The shield reads the mail before it is encrypted to the owner.
		if ch, cb, sh, err = r.shield(ctx, alias, envFrom, from, customer, msg, ch, cb, raw, dedupe, &out); err != nil {
			return "", err
		}
		h, b, note, err := r.cfg.PGP.ForOwner(inbox, ch, cb)
		if err != nil {
			r.log.Warn("forward not encrypted", "thread", redact.Token(token), "why", redact.Err(err))
			h, b = ch, cb
		}
		switch {
		case opened && (note == "off" || err != nil):
			note = "decrypted by the relay and forwarded as plain mail, because this mailbox has no owner key or encryption failed"
		case opened:
			note = "decrypted by the relay, then " + note
		}
		if note != "off" {
			out.Extra = append(out.Extra, [2]string{"X-AliasZero-PGP", note})
		}
		if v := r.cfg.PGP.Autocrypt(r.replyAddress(token, alias.Address)); v != "" {
			out.Extra = append(out.Extra, [2]string{"Autocrypt", v})
		}
		// A key is learnt only from mail whose sender Cloudflare's DMARC
		// check proved, and only when replies go to that same address.
		if dmarcPassed(msg) && sameAddr(from.Address, customer.Address) {
			if n := r.cfg.PGP.Learn(ctx, from.Address, msg.Header); n != "" {
				r.log.Info("customer key", "thread", redact.Token(token), "result", n)
			}
		}
		src = &Message{Header: h, Body: b}
	}
	if len(others) > 0 {
		out.Extra = append(out.Extra, [2]string{ccHeader, strings.Join(others, ", ")})
	}
	out.Extra = append(out.Extra, r.listHeaders(msg, raw, from)...)
	if r.cfg.SealResults {
		if v := trustedResults(msg); v != "" {
			out.Extra = append(out.Extra, [2]string{authctx.Header, v})
		}
	}
	verdict.label(&out)
	// The conversation and the forward's ids are written as pending before
	// the send. A database error then stops before anything went out, so a
	// retried delivery is never forwarded twice, and the owner's answer
	// always finds its conversation. A failed send removes the pending rows,
	// so the retried delivery is forwarded and not taken for a duplicate.
	// Both rows give the customer's id as the outward id: one is found by
	// the dedupe key, the other by the forward's own id that the owner's
	// reply quotes.
	ids := []store.ForwardID{{Key: dedupe, Outward: msgID}, {Key: forwardID, Outward: msgID}}
	var created *store.Thread
	if newThread {
		created = &store.Thread{
			Token: token, Alias: alias.String(), CustomerName: DisplayName(customer), CustomerAddr: lowerAddr(customer.Address), Apart: apart,
		}
	}
	if held, err := r.heldAfterMaybe(ctx, "forward", dedupe); err != nil {
		return "", err
	} else if held {
		r.log.Info("forward may already have arrived, retry later")
		return "", ErrInFlight
	}
	if err := r.store.ReserveForward(ctx, created, token, ids); errors.Is(err, store.ErrDuplicate) {
		r.log.Info("duplicate delivery ignored", "alias", alias.Address)
		return Dropped, nil
	} else if err != nil {
		return "", fmt.Errorf("record forward: %w", err)
	}
	if err := r.send.Send(ctx, alias.Address, inbox, out.Build(src)); err != nil {
		r.markMaybeSent(ctx, "forward", dedupe, err)
		if rerr := r.store.ReleaseForward(ctx, token, ids, newThread); rerr != nil {
			r.log.Error("failed forward not released", "thread", redact.Token(token), "err", redact.Err(rerr))
		}
		r.failed(ctx, FailedForward, inbox, err)
		res := sendFailed("forward", err, false)
		if errors.As(res, new(Rejected)) {
			r.noteRefusedForward(ctx, alias, inbox, from, customer, msg, dedupe, domainKey, err)
		}
		return "", &sendFailure{kind: FailedForward, cause: err, err: res}
	}
	// A row left pending is found by nothing, so a retry sends again: a rare
	// duplicate rather than lost mail.
	if err := r.store.ForwardSent(ctx, ids); err != nil {
		r.log.Error("forward sent but not marked sent", "thread", redact.Token(token), "err", redact.Err(err))
	}
	r.sent(ctx, eventSent)
	r.learn(ctx, sh)
	if unproven && r.cfg.DailySendLimit > 0 {
		r.sent(ctx, eventSentUnproven)
	}
	if r.cfg.DailySendLimit > 0 {
		if org != "" {
			if err := r.store.AddEvent(ctx, eventSentDomain, r.store.Index("sent-domain", org)); err != nil {
				r.log.Error("count send", "err", redact.Err(err))
			}
		}
		if inReserve {
			if err := r.store.AddEvent(ctx, eventSentReserve, reserveKey); err != nil {
				r.log.Error("count send", "err", redact.Err(err))
			}
		}
	}
	if r.cfg.RatePerHour > 0 {
		if err := r.store.AddEvent(ctx, eventInbound, customerKey); err != nil {
			r.log.Error("count customer message", "err", redact.Err(err))
		}
	}
	r.countDomain(ctx, domainKey, unproven)
	if proven {
		if err := r.store.MarkProvenSender(ctx, token, from.Address); err != nil {
			r.log.Error("forward sent but its proven sender not noted", "thread", redact.Token(token), "err", redact.Err(err))
		}
	}
	if len(newCc) > 0 {
		if _, err := r.store.AddThreadCc(ctx, token, newCc, maxCc); err != nil {
			r.log.Error("forward sent but its Cc not kept", "thread", redact.Token(token), "err", redact.Err(err))
		}
	}
	_ = r.store.Touch(ctx, token)
	r.log.Info("forwarded", "thread", redact.Token(token), "alias", alias.Address)
	return Forwarded, nil
}

// senderName is the name the owner sees on a forwarded message. A display
// name can say anything, so it shows the real address too, and the reply
// address when it differs. When Cloudflare's own check says the sender's
// domain did not pass DMARC, it starts with "Unverified:". This only warns:
// the mail is still forwarded. apart is an unproven mail whose From proved
// itself earlier in the conversation it would have joined, and says so.
func (r *Relay) senderName(from, customer *mail.Address, msg *Message, apart bool) string {
	if r.cfg.PlainSender {
		return DisplayName(from)
	}
	// Addresses show their domain as browsers show a look-alike host name
	// (displayDomain), so a domain that mixes scripts can't pass for the
	// Latin one, even when DMARC passed for it.
	name := DisplayName(from)
	if strings.EqualFold(name, from.Address) {
		name = displayAddress(from.Address)
	} else {
		name += " (" + displayAddress(from.Address) + ")"
	}
	if !sameAddr(customer.Address, from.Address) {
		name += ", replies go to " + displayAddress(customer.Address)
	}
	switch {
	case apart:
		name = "Unverified, earlier mail from this address was verified: " + name
	case dmarcFailed(msg):
		name = "Unverified: " + name
	}
	return name
}

// cloudflareAuthServ is the authserv-id Cloudflare Email Routing puts on the
// Authentication-Results header it adds.
const cloudflareAuthServ = "mx.cloudflare.net"

// maxMappedIDs bounds the store lookups for one forward's References.
const maxMappedIDs = 20

// ownerIDs swaps each id the relay gave an owner's mail for the id that
// mail had in the owner's mailbox, so a customer's answer threads under the
// owner's own sent mail (RFC 5322 section 3.6.4). Other ids stay. Only the
// last maxMappedIDs are looked up, the end of References being the newest.
// Only ids of the conversation token are swapped: an id of another
// conversation, another inbox's included, stays as the customer wrote it.
func (r *Relay) ownerIDs(ctx context.Context, token string, ids []string) []string {
	out := slices.Clone(ids)
	for i := max(0, len(out)-maxMappedIDs); i < len(out); i++ {
		if own, err := r.store.OwnerID(ctx, token, out[i]); err == nil {
			out[i] = own
		}
	}
	return out
}

// dmarcFailed reads the topmost Authentication-Results header, which is the
// one the receiving server added last. Lower ones may come from the sender
// and are not trusted. It reports true only when that header is Cloudflare's
// and gives a DMARC result other than pass. A missing header, another
// server's header or no DMARC result reports false, so nothing is labelled.
// A pass for a domain other than the From domain counts as failed too.
func dmarcFailed(msg *Message) bool {
	return dmarcResult(msg) != "" && !dmarcPassed(msg)
}

// dmarcPassed reports whether Cloudflare's topmost header says DMARC pass
// for the domain of the From the owner sees. The result names the domain it
// checked in header.from (RFC 7489 section 11.2, RFC 9989 section 4.4), and
// a pass for any other domain says nothing about this From.
func dmarcPassed(msg *Message) bool {
	v, checked := edgeResult(msg, "dmarc", "header.from")
	if v != "pass" {
		return false
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		return false
	}
	d := asciiDomain(domainOf(from.Address))
	return d != "" && asciiDomain(domainOf(checked)) == d
}

// asciiDomain is d in its ASCII (A-label) form, so a From with a UTF-8
// domain (RFC 6532) matches a header.from the validator wrote in punycode.
// RFC 5890 section 2.3.2.4 makes labels equal in that form. A name that does
// not convert is kept as it is.
func asciiDomain(d string) string {
	if a, err := idna.Lookup.ToASCII(d); err == nil {
		return strings.ToLower(a)
	}
	return d
}

// dmarcResult is the DMARC result in the topmost Authentication-Results
// header when Cloudflare added it, or "". Cloudflare adds exactly one such
// header. When more than one header names Cloudflare's authserv-id, a
// sender wrote one into the mail, and RFC 8601 section 5 says a receiver
// should remove headers that claim its own authserv-id. The topmost one can
// then not be trusted either, so the result is "fail".
func dmarcResult(msg *Message) string {
	v, _ := edgeResult(msg, "dmarc", "")
	return v
}

// edgeResult reads one method's result from the topmost
// Authentication-Results header when Cloudflare added it, with the value
// of the named property (such as smtp.mailfrom for spf). It returns "" when
// the header is missing, is another server's or has no such method. When
// more than one header claims Cloudflare's authserv-id the result is
// "fail", as dmarcResult explains.
func edgeResult(msg *Message, method, prop string) (string, string) {
	vals := msg.Header.Values("Authentication-Results")
	if len(vals) == 0 || authServID(vals[0]) != cloudflareAuthServ {
		return "", ""
	}
	for _, v := range vals[1:] {
		if authServID(v) == cloudflareAuthServ {
			return "fail", ""
		}
	}
	parts := resinfos(strings.ToLower(vals[0]))
	for _, p := range parts[1:] {
		v, ok := strings.CutPrefix(strings.TrimSpace(p), method+"=")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			return "", ""
		}
		got := ""
		if prop != "" {
			for _, w := range f[1:] {
				if pv, ok := strings.CutPrefix(w, prop+"="); ok {
					got = strings.Trim(pv, `"`)
					break
				}
			}
		}
		return f[0], got
	}
	return "", ""
}

// authServID is the authserv-id that opens an Authentication-Results value,
// in lower case.
// trustedResults is the topmost Authentication-Results when the receiving
// edge wrote it and no other field claims the edge's authserv-id, cleaned for
// the ARC set, or "". Anything below it came from the sender and is not ours
// to vouch for.
func trustedResults(msg *Message) string {
	vals := msg.Header.Values("Authentication-Results")
	if len(vals) == 0 || authServID(vals[0]) != cloudflareAuthServ {
		return ""
	}
	for _, v := range vals[1:] {
		if authServID(v) == cloudflareAuthServ {
			return ""
		}
	}
	return authctx.Clean(vals[0])
}

func authServID(v string) string {
	if f := strings.Fields(resinfos(strings.ToLower(v))[0]); len(f) > 0 {
		return f[0]
	}
	return ""
}

// resinfos splits an Authentication-Results value at the ";" that RFC 8601
// section 2.2 puts after the authserv-id and between resinfo parts. A ";"
// inside a comment (RFC 5322 section 3.2.2, nested, with quoted-pairs) or a
// quoted string (RFC 5322 section 3.2.4, which RFC 8601 allows as a
// property value) is not a separator. Comments are dropped, as CFWS carries
// no result. The first element is the authserv-id part.
func resinfos(v string) []string {
	var parts []string
	var b strings.Builder
	depth, quoted := 0, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case depth > 0:
			switch c {
			case '\\':
				i++
			case '(':
				depth++
			case ')':
				depth--
			}
		case quoted:
			b.WriteByte(c)
			switch c {
			case '\\':
				if i+1 < len(v) {
					i++
					b.WriteByte(v[i])
				}
			case '"':
				quoted = false
			}
		case c == '(':
			depth = 1
			b.WriteByte(' ')
		case c == '"':
			quoted = true
			b.WriteByte(c)
		case c == ';':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(parts, b.String())
}

func aliasName(a *mail.Address) string {
	if a.Name != "" {
		return DisplayName(a)
	}
	return a.Address
}

// maxThreadIDs caps how many ids findThread looks up. Each lookup costs an
// HMAC and a query, and a customer can send a References header with hundreds
// of thousands of ids. A real thread's newest ids come first, so 100 is plenty.
const maxThreadIDs = 100

// findThread looks for a known id among In-Reply-To and References, newest
// first.
func (r *Relay) findThread(ctx context.Context, msg *Message) (string, error) {
	ids := append(MessageIDs(msg.Header.Get("In-Reply-To")), reverse(MessageIDs(msg.Header.Get("References")))...)
	if len(ids) > maxThreadIDs {
		ids = ids[:maxThreadIDs]
	}
	for _, id := range ids {
		token, _, err := r.store.Lookup(ctx, id)
		if err == nil {
			return token, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
	}
	return "", nil
}

// singleHeaders may appear at most once in a message (RFC 5322 section 3.6).
// Names are in the canonical form textproto uses.
var singleHeaders = []string{"Sender", "Reply-To", "To", "Cc", "Bcc", "Date", "Message-Id", "In-Reply-To", "References", "Subject",
	"Mime-Version", "Content-Type", "Content-Transfer-Encoding"}

// MaxReplyAge is how old an owner's reply may be, by its Date header.
const MaxReplyAge = 7 * 24 * time.Hour

// signCount is how many instances of the header name a signature covers.
func signCount(keys []string, name string) int {
	n := 0
	for _, k := range keys {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			n++
		}
	}
	return n
}

// addressedTo reports whether To, or Cc when withCc is set, names addr.
func addressedTo(msg *Message, addr string, withCc bool) bool {
	headers := []string{"To"}
	if withCc {
		headers = append(headers, "Cc")
	}
	for _, h := range headers {
		for _, v := range msg.Header.Values(h) {
			list, err := mail.ParseAddressList(v)
			if err != nil {
				continue
			}
			for _, a := range list {
				if sameAddr(a.Address, addr) {
					return true
				}
			}
		}
	}
	return false
}

// ownerReply sends the owner's reply to the customer as the support address.
// The sender is checked before anything about the conversation is told, as
// for start and confirm addresses: an outsider's mail to a real reply
// address and to a made-up one gets the same answer after the same work,
// so the answer tells no real token from a guess (OWASP Authentication
// Cheat Sheet, "Authentication and Error Messages"). Only mail that passes
// the owner check learns that a conversation is unknown.
func (r *Relay) ownerReply(ctx context.Context, rcpt, token, domain string, msg *Message, raw []byte) (Result, error) {
	var t store.Thread
	var alias *mail.Address
	known := false
	// Tokens are lower-case base32, see newToken.
	if asciiOnly(token) {
		var err error
		t, err = r.store.Thread(ctx, token)
		switch {
		case err == nil:
			known = true
		case !errors.Is(err, store.ErrNotFound):
			return "", err
		}
	}
	if known {
		var err error
		if alias, err = mail.ParseAddress(t.Alias); err != nil {
			return "", fmt.Errorf("stored alias: %w", err)
		}
		// A conversation's token is only good at its own domain, so the
		// same token on another of our domains looks like any unknown
		// address.
		known = domainKey(domain) == domainKey(r.domainOf(alias.Address))
	}
	// Only the mailboxes of the conversation's own support address may
	// answer it, so one address's mailbox can never write as another. For
	// an unknown conversation every owner mailbox is checked, as for a
	// start address.
	owners, at, logID := r.allOwners(), rcpt, "unknown"
	if known {
		owners, at, logID = r.groupFor(alias.Address).owners, r.replyAddress(token, alias.Address), redact.Token(token)
	}
	if _, err := r.checkOwnerMail(ctx, msg, raw, at, logID, owners); errors.Is(err, errAutomatic) {
		return Dropped, nil
	} else if err != nil {
		return "", err
	}
	if !known {
		return "", Rejected{"unknown or expired conversation"}
	}
	if t.Status != store.StatusOpen {
		r.log.Info("reply to a closed conversation refused", "thread", redact.Token(token))
		return "", Rejected{"this conversation was closed in AliasZero, reopen it with aliaszero reopen to answer"}
	}
	// A reply the relay has seen before, for example a replayed or retried
	// delivery, is not sent twice. With no Message-ID the hash of the whole
	// message stands in for it.
	ownerID := firstID(msg.Header.Get("Message-Id"))
	dedupe := ownerID
	if dedupe == "" {
		dedupe = rawKey(raw)
	}
	if tok, _, err := r.store.Lookup(ctx, dedupe); err == nil {
		if tok == token {
			r.log.Info("duplicate reply ignored", "thread", redact.Token(token))
			return Replied, nil
		}
		return "", Rejected{"this message was already sent in another conversation"}
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if err := r.underDailyLimit(ctx, eventOwnerSent, alias); err != nil {
		return "", err
	}
	if err := r.refuseSuppressed(ctx, t.CustomerAddr); err != nil {
		return "", err
	}

	// Map every id the owner's mail app put in the header to the id the
	// customer saw, and drop ids the customer never saw.
	var refs []string
	seen := map[string]bool{}
	for _, id := range append(MessageIDs(msg.Header.Get("References")), MessageIDs(msg.Header.Get("In-Reply-To"))...) {
		tok, outward, err := r.store.Lookup(ctx, id)
		if err != nil || tok != token || seen[outward] {
			continue
		}
		seen[outward] = true
		refs = append(refs, outward)
	}
	inReplyTo := ""
	if ids := MessageIDs(msg.Header.Get("In-Reply-To")); len(ids) > 0 {
		if tok, outward, err := r.store.Lookup(ctx, ids[0]); err == nil && tok == token {
			inReplyTo = outward
		}
	}
	if inReplyTo == "" {
		var err error
		if inReplyTo, err = r.store.LastOutwardID(ctx, token); err != nil {
			return "", fmt.Errorf("last message: %w", err)
		}
		if !seen[inReplyTo] {
			refs = append(refs, inReplyTo)
		}
	}

	outID := NewMessageID(r.domainOf(alias.Address))
	if ownerID == "" {
		ownerID = dedupe
	}
	msg, wanted, err := r.openReply(msg, redact.Token(token))
	if err != nil {
		return "", err
	}
	head, body, err := r.scrubLeaks(msg, alias, r.replyAddress(token, alias.Address), t.CustomerAddr)
	if err != nil {
		return "", err
	}
	cc, err := r.replyCc(ctx, token)
	if err != nil {
		return "", err
	}
	out := Outgoing{
		From:       alias,
		To:         &mail.Address{Name: t.CustomerName, Address: t.CustomerAddr},
		Cc:         cc,
		Subject:    head.Get("Subject"),
		Date:       r.now(),
		MessageID:  outID,
		InReplyTo:  inReplyTo,
		References: refs,
	}
	reply, err := r.forCustomer(ctx, alias, t.CustomerAddr, &Message{Header: head, Body: body}, wanted, &out, redact.Token(token), "reply")
	if err != nil {
		return "", err
	}
	// The check above and the send are not one step, so one mail delivered
	// to two reply addresses at the same moment could pass the check twice.
	// Reserving its id first lets only one delivery send it. The record
	// lasts 30 days, longer than the Date window, also when
	// ALIASZERO_KEEP_DAYS prunes the conversation sooner.
	if held, err := r.heldAfterMaybe(ctx, "reply", dedupe); err != nil {
		return "", err
	} else if held {
		r.log.Info("reply may already have arrived, retry later")
		return "", ErrInFlight
	}
	reserve := r.store.Index("replay", "reply "+dedupe)
	if first, err := r.store.FirstTime(ctx, reserve); err != nil {
		return "", err
	} else if !first {
		if tok, _, err := r.store.Lookup(ctx, dedupe); err == nil && tok == token {
			r.log.Info("duplicate reply ignored", "thread", redact.Token(token))
			return Replied, nil
		}
		r.log.Warn("reply already sent in another conversation refused", "thread", redact.Token(token))
		return "", Rejected{"this message was already sent in another conversation"}
	}
	rcpts := []string{t.CustomerAddr}
	for _, a := range cc {
		rcpts = append(rcpts, a.Address)
	}
	refused, err := r.sendReply(ctx, token, alias.Address, rcpts, out.Build(reply))
	if err != nil {
		r.markMaybeSent(ctx, "reply", dedupe, err)
		_ = r.store.Forget(ctx, reserve)
		r.failed(ctx, FailedReply, t.CustomerAddr, err)
		return "", &sendFailure{kind: FailedReply, cause: err, err: sendFailed("send reply", err, true)}
	}
	for addr, err := range refused {
		r.failed(ctx, FailedReply, addr, err)
		r.log.Warn("reply not taken for one Cc", "thread", redact.Token(token), "to", redact.Email(addr), "err", redact.Err(err))
	}
	r.sent(ctx, eventOwnerSent)
	if err := r.store.AddOwnerSent(ctx, token, ownerID, outID); err != nil {
		r.log.Error("reply sent but not recorded", "thread", redact.Token(token), "err", redact.Err(err))
	}
	_ = r.store.Touch(ctx, token)
	r.log.Info("replied", "thread", redact.Token(token), "alias", alias.Address)
	return Replied, nil
}

// forCustomer encrypts an owner's mail to the customer's key when the
// customer publishes one, and adds the relay's Autocrypt header to out.
// wanted says the owner's mail arrived encrypted. what is "reply" or
// "start mail".
func (r *Relay) forCustomer(ctx context.Context, alias *mail.Address, customer string, m *Message, wanted bool, out *Outgoing, logID, what string) (*Message, error) {
	if r.cfg.PGP == nil {
		return m, nil
	}
	h, b, note, err := r.cfg.PGP.ForCustomer(ctx, alias.Address, customer, content(m.Header), m.Body, wanted)
	switch {
	case errors.Is(err, pgp.ErrRefusePlain):
		r.log.Warn("encrypted "+what+" refused, the customer has no key", "thread", logID)
		return nil, Rejected{"you sent this " + what + " encrypted, but the customer has no OpenPGP key, and AliasZero is set not to send encrypted mail on as plain mail (ALIASZERO_PGP_REPLY_FALLBACK=refuse)"}
	case err != nil:
		// Only a warning: the mail still goes out, as plain mail.
		r.log.Warn(what+" not encrypted", "thread", logID, "why", redact.Err(err))
	case note != "off":
		r.log.Info(what+" encryption", "thread", logID, "result", note)
		m = &Message{Header: h, Body: b}
	}
	if v := r.cfg.PGP.Autocrypt(alias.Address); v != "" {
		out.Extra = append(out.Extra, [2]string{"Autocrypt", v})
	}
	return m, nil
}

// refuseEncrypted is the bounce for an encrypted owner mail the relay
// can't open. what is "reply" or "start mail".
func refuseEncrypted(what string) string {
	return "AliasZero can't open this encrypted " + what + ", so it can't remove your own address from it, and the encryption itself can name your key. " +
		"Send it without encryption. " +
		"The server owner can let such mail through unchanged with ALIASZERO_ENCRYPTED_REPLIES=pass"
}

// refuseEncryptedKey is refuseEncrypted when the relay publishes a key the
// owner's mail app could have used instead.
func refuseEncryptedKey(what string) string {
	return "AliasZero can't open this encrypted " + what + ", so it can't remove your own address from it, and the encryption itself can name your key. " +
		"Send it without encryption, or encrypt it only to the key AliasZero publishes for its own addresses. " +
		"The server owner can let such mail through unchanged with ALIASZERO_ENCRYPTED_REPLIES=pass"
}

// openReply decrypts an owner's reply that is encrypted to the relay key,
// so it can be cleaned like any other reply. wanted reports that it arrived
// encrypted. A reply encrypted in a way the relay can't open (to the
// customer's key, with S/MIME, or with an inline block inside a multipart
// mail) is refused, or with ALIASZERO_ENCRYPTED_REPLIES=pass sent unchanged.
func (r *Relay) openReply(msg *Message, logID string) (*Message, bool, error) {
	return r.openOwnerMail(msg, logID, "reply")
}

// openStart is openReply for an owner's start mail. A mail app that finds
// the key the relay publishes for the support address, as Proton does,
// encrypts the start to it. Sent on unopened, the person would get mail
// nobody but the relay can read, and a sending service such as Resend
// refuses it because it has no text part.
func (r *Relay) openStart(msg *Message) (*Message, bool, error) {
	return r.openOwnerMail(msg, "start", "start mail")
}

func (r *Relay) openOwnerMail(msg *Message, logID, what string) (*Message, bool, error) {
	ch := content(msg.Header)
	if !pgp.Encrypted(ch, msg.Body) {
		return msg, false, nil
	}
	if r.cfg.PGP != nil {
		o, err := r.cfg.PGP.Open(ch, msg.Body)
		if err != nil {
			r.log.Warn("encrypted "+what+" not opened", "thread", logID, "why", redact.Err(err))
		}
		if o != nil {
			h := textproto.MIMEHeader{}
			for k, v := range msg.Header {
				h[k] = v
			}
			for _, k := range append(contentHeaders, "Content-Disposition") {
				h.Del(k)
			}
			for k, v := range o.Header {
				h[k] = v
			}
			if hiddenSubject(h.Get("Subject")) && o.Subject != "" {
				h.Set("Subject", mime.QEncoding.Encode("utf-8", o.Subject))
			}
			r.log.Info("encrypted "+what+" opened with the relay key", "thread", logID)
			return &Message{Header: h, Body: o.Body}, true, nil
		}
	}
	if r.cfg.EncryptedReplies == "pass" {
		r.log.Info("encrypted "+what+" passed through unchanged", "thread", logID)
		return msg, false, nil
	}
	r.log.Warn("encrypted "+what+" refused", "thread", logID)
	if r.cfg.PGP != nil && r.cfg.PGP.Autocrypt("support@"+r.cfg.Domain) != "" {
		return nil, false, Rejected{refuseEncryptedKey(what)}
	}
	return nil, false, Rejected{refuseEncrypted(what)}
}

// hiddenSubject reports a Subject that a mail app put in place of the real
// one, which it moved inside the encrypted part.
func hiddenSubject(s string) bool {
	s = strings.TrimSpace(s)
	// "[...]" is the placeholder RFC 9788 (Header Protection) shows; "..."
	// is the older one Thunderbird and Autocrypt clients use.
	return s == "" || s == "..." || s == "[...]" || s == "…" || s == "Encrypted Message" || s == "Encrypted message"
}

// notOwner is the refusal for mail that is not proven to come from the
// mailbox owner, whether its From is a stranger or its signature fails.
const notOwner = "this address only accepts replies from the mailbox owner"

// errAutomatic marks an automatic answer from the owner's mailbox, which is
// dropped without a bounce.
var errAutomatic = errors.New("automatic reply")

// checkOwnerMail checks that a message for one of the reply addresses was
// written by the mailbox owner, signed by the owner's provider for rcpt, and
// is fresh. logID names the conversation in the log. toSigned reports
// whether rcpt is in a To or Cc header the signature covers. It is false for
// mail let through by the Outlook exception or ALIASZERO_ALLOW_UNSIGNED_TO,
// and true when DKIM checks are off. owners are the mailboxes allowed to
// write to rcpt.
// ownerCheck is what checkOwnerMail found out about a mail that passed.
type ownerCheck struct {
	toSigned      bool // the address it arrived at is in a signed To or Cc
	subjectSigned bool // the DKIM signature covers Subject
}

func (r *Relay) checkOwnerMail(ctx context.Context, msg *Message, raw []byte, rcpt, logID string, owners []string) (ownerCheck, error) {
	toSigned, subjectSigned := true, true
	// DKIM verifies every header line and the bottom copy of each signed
	// header, while these checks read what the header reader returned and
	// the top copy. So the reply must read in full, with each of these
	// headers at most once (RFC 5322 section 3.6 allows no more), and then
	// both sides see the same values.
	if msg.Incomplete {
		r.log.Warn("reply with a broken header line refused", "thread", logID)
		return ownerCheck{}, Rejected{"the reply has a broken header line"}
	}
	froms := msg.Header.Values("From")
	if len(froms) != 1 {
		r.log.Warn("reply with several From headers refused", "thread", logID)
		return ownerCheck{}, Rejected{"the reply must have exactly one From header"}
	}
	for _, k := range singleHeaders {
		if len(msg.Header.Values(k)) > 1 {
			r.log.Warn("reply with a repeated header refused", "thread", logID, "header", k)
			return ownerCheck{}, Rejected{"the reply has more than one " + k + " header"}
		}
	}
	from, perr := mail.ParseAddress(froms[0])
	if perr != nil {
		return ownerCheck{}, Rejected{"no valid From address"}
	}
	// A stranger and a failed signature get the same answer, so the answer
	// does not tell whether a guessed address is the owner's. The signature
	// is checked before the From is compared with the owners, whoever the
	// From is, so the time taken and the key lookups the signer's name
	// server sees don't tell it either.
	var v *dkim.Verification
	var verr error
	if r.cfg.RequireDKIM {
		_, fromDomain, _ := strings.Cut(from.Address, "@")
		v, verr = verifyOwner(raw, fromDomain, r.cfg.LookupTXT)
	}
	if !(group{owners: owners}).has(from.Address) {
		r.log.Warn("reply from a stranger refused", "thread", logID)
		return ownerCheck{}, Rejected{notOwner}
	}
	if r.cfg.RequireDKIM {
		if verr != nil {
			r.log.Warn("reply failed sender check", "thread", logID, "err", redact.Err(verr))
			return ownerCheck{}, Rejected{notOwner}
		}
		// The Date window is what stops an old signed mail from being sent
		// again, so the signature must cover Date and Message-ID. Gmail,
		// Proton, iCloud and Outlook all sign both.
		if !signs(v.HeaderKeys, "date") || !signs(v.HeaderKeys, "message-id") {
			r.log.Warn("reply signature does not cover Date and Message-ID", "thread", logID)
			return ownerCheck{}, r.refuseOwner(ctx, from.Address, rcpt, "unsigned-date", "your provider's DKIM signature does not cover the mail's Date and Message-ID headers, so it could be sent again later")
		}
		// A signed mail could be captured and sent to another reply or start
		// address, with an unsigned To or Cc added on top or swapped in. So
		// the address the mail arrived at must be in a header the signature
		// covers. Each of To and Cc appears at most once (singleHeaders), so
		// a name in h= covers that one copy (RFC 6376 section 5.4.2). Gmail
		// and Proton sign To and Cc. iCloud signs To but not Cc, so for
		// iCloud only To counts. Outlook.com and Microsoft 365 sign neither,
		// so their replies are let through by the Outlook exception below,
		// which checks that Microsoft really made the signature.
		subjectSigned = signs(v.HeaderKeys, "subject")
		var err error
		if toSigned, err = r.checkSignedRecipient(msg, raw, rcpt, v, logID); err != nil {
			var rej Rejected
			if errors.As(err, &rej) {
				return ownerCheck{}, r.refuseOwner(ctx, from.Address, rcpt, "recipient", rej.Reason)
			}
			return ownerCheck{}, err
		}
		// The signature's own time, when it has one, must be as fresh as the
		// Date header. A signature without t= is legal (RFC 6376 section
		// 3.5) and skips this check.
		if signatureTooOld(v, r.now()) {
			r.log.Warn("reply with an old signature refused", "thread", logID)
			return ownerCheck{}, r.refuseOwner(ctx, from.Address, rcpt, "old", tooOld)
		}
	}
	// A signed reply is only good for a few days, so an old captured copy
	// cannot be sent again once its Message-ID has been pruned. Without DKIM
	// checks the From is not proven, so no note goes out.
	if d, err := mail.ParseDate(msg.Header.Get("Date")); err != nil {
		r.log.Warn("reply without a valid Date refused", "thread", logID)
		return ownerCheck{}, r.refuseOwnerIf(ctx, r.cfg.RequireDKIM, from.Address, rcpt, "no-date", "the mail has no valid Date header")
	} else if age := r.now().Sub(d); age > MaxReplyAge || age < -24*time.Hour {
		r.log.Warn("reply with an out-of-range date refused", "thread", logID)
		return ownerCheck{}, r.refuseOwnerIf(ctx, r.cfg.RequireDKIM, from.Address, rcpt, "old", tooOld)
	}
	// An out-of-office or other automatic answer from the owner's mailbox
	// would reach the customer as support, in the owner's own words, and two
	// auto-responders could loop through the relay. RFC 3834 marks such mail
	// with Auto-Submitted, and older responders with Precedence or
	// X-Autoreply. It is dropped without a bounce, which would loop too.
	// It is checked last, so only mail that passed every other check is
	// dropped quietly. An earlier check would let an added Auto-Submitted
	// line on an old copy tell the owner apart from a stranger.
	if automatic(msg) {
		r.log.Info("automatic reply from the owner not sent", "thread", logID)
		return ownerCheck{}, errAutomatic
	}
	return ownerCheck{toSigned: toSigned, subjectSigned: subjectSigned}, nil
}

// tooOld is the owner-only reason for a mail outside the Date window.
const tooOld = "the mail is too old or dated in the future, write it again"

// eventOwnerNote counts the notes that tell an owner why the relay refused
// a mail from their own mailbox.
const eventOwnerNote = "owner-refusal-note"

// refuseOwner refuses a mail whose From is an owner and whose DKIM signature
// verified but which failed a later check. The sender sees notOwner, the
// answer a stranger gets, so the answer does not confirm which address is
// the owner's (OWASP Authentication Cheat Sheet, "Authentication and Error
// Messages"). The reason goes to the owner's own mailbox, at most once a
// day for each owner and kind, so a replayed copy can't fill it.
func (r *Relay) refuseOwner(ctx context.Context, owner, rcpt, kind, reason string) error {
	return r.refuseOwnerIf(ctx, true, owner, rcpt, kind, reason)
}

// refuseOwnerIf is refuseOwner that sends the note only when verified.
func (r *Relay) refuseOwnerIf(ctx context.Context, verified bool, owner, rcpt, kind, reason string) error {
	if verified {
		r.noteOwnerRefusal(ctx, strings.ToLower(owner), rcpt, kind, reason)
	}
	return Rejected{notOwner}
}

func (r *Relay) noteOwnerRefusal(ctx context.Context, owner, rcpt, kind, reason string) {
	alias := r.aliasForRcpt(rcpt)
	if alias == nil {
		return
	}
	key := r.store.Index(eventOwnerNote, owner+"|"+kind)
	n, err := r.store.CountEvents(ctx, eventOwnerNote, key, r.now().Add(-24*time.Hour))
	if err != nil {
		r.log.Error("count owner notes", "err", redact.Err(err))
		return
	}
	if n > 0 {
		return
	}
	if err := r.store.AddEvent(ctx, eventOwnerNote, key); err != nil {
		r.log.Error("count owner note", "err", redact.Err(err))
		return
	}
	text := "AliasZero refused a mail from your mailbox that was sent to " + rcpt + ".\n\n" +
		"The reason: " + reason + ".\n\n" +
		"The sender was only told that this address takes mail from its owner, the same " +
		"answer anyone else gets, so the refusal does not show which address is yours. " +
		"If you did not send this mail, someone may have sent on an old copy of one of " +
		"yours, and nothing went out.\n\n" +
		"You get this note at most once a day for each reason.\n"
	note := r.plainNote(alias, owner, "AliasZero refused a mail from your mailbox", text)
	if err := r.send.Send(ctx, alias.Address, owner, note); err != nil {
		r.failed(ctx, FailedNote, owner, err)
		r.log.Error("send owner note", "err", redact.Err(err))
	}
}

// checkSignedRecipient makes sure rcpt is in a To or Cc header that the
// owner's DKIM signature covers, or, for a signature that covers no To at
// all, that the Outlook exception or ALIASZERO_ALLOW_UNSIGNED_TO lets the
// reply through. It reports whether rcpt was in a signed header.
func (r *Relay) checkSignedRecipient(msg *Message, raw []byte, rcpt string, v *dkim.Verification, logID string) (bool, error) {
	if signCount(v.HeaderKeys, "to") > 0 {
		if addressedTo(msg, rcpt, false) {
			return true, nil
		}
		if addressedTo(msg, rcpt, true) {
			if signCount(v.HeaderKeys, "cc") > 0 {
				return true, nil
			}
			r.log.Warn("reply with this address only in an unsigned Cc refused", "thread", logID)
			return false, Rejected{"this address is only in the reply's Cc header, which your provider's DKIM signature does not cover, so someone could have added it. Send it again with this address in To"}
		}
		r.log.Warn("signed reply not addressed to this address refused", "thread", logID)
		return false, Rejected{"the address this mail was sent to is not in its signed To or Cc header"}
	}
	switch {
	case !r.cfg.RefuseOutlook && microsoftSigned(msg, v, r.cfg.LookupCNAME):
		r.log.Info("Outlook reply accepted without a signed To", "thread", logID, "signer", v.Domain)
	case r.cfg.AllowUnsignedTo:
		r.log.Warn("reply with an unsigned To accepted by ALIASZERO_ALLOW_UNSIGNED_TO", "thread", logID)
	default:
		r.log.Warn("reply signature does not cover To", "thread", logID)
		return false, Rejected{"your mail provider does not sign the To header of your mail, so this reply can't be tied to this address. Outlook.com and Microsoft 365 replies are accepted anyway. To accept other such providers too, set ALIASZERO_ALLOW_UNSIGNED_TO=1 after reading the risk in the README"}
	}
	if !addressedTo(msg, rcpt, true) {
		r.log.Warn("reply not addressed to this address refused", "thread", logID)
		return false, Rejected{"the address this mail was sent to is not in its To or Cc header"}
	}
	return false, nil
}

// signatureTooOld reports whether a DKIM signature's t= tag is older than
// MaxReplyAge. A signature without t= is not judged by age.
func signatureTooOld(v *dkim.Verification, now time.Time) bool {
	return !v.Time.IsZero() && now.Sub(v.Time) > MaxReplyAge
}

// scrubLeaks applies the leak policy to the reply's body and to the header
// values copied from it: the owner's own addresses, and this domain's reply
// addresses, become the support address, and the owner's display name in a
// quote line or a file name becomes the support name.
func (r *Relay) scrubLeaks(msg *Message, alias *mail.Address, replyAddr, customer string) (textproto.MIMEHeader, []byte, error) {
	if r.cfg.LeakPolicy == LeakOff {
		h, b := r.customerAddresses(msg.Header, msg.Body, alias, replyAddr, customer)
		return h, b, nil
	}
	owners := r.privateAddresses()
	s := newScrubber(append([]string{replyAddr}, owners...), alias.Address)
	if s == nil {
		return msg.Header, msg.Body, nil
	}
	// The reply address may stay in a signed part. It only reaches the relay,
	// which takes mail there from the owner's own mailbox alone.
	s.signedOnly(owners)
	s.withNames(append(ownerNames(msg), r.cfg.OwnerNames...), aliasName(alias))
	s.withOrganizer(replyAddr, customer)
	// A signed reply is sent on unsigned, see unwrapSigned.
	top, topBody, _ := unwrapSigned(msg.Header, msg.Body)
	top, topBody = r.customerAddresses(top, topBody, alias, replyAddr, customer)
	body, err := s.Scrub(top, topBody)
	if errors.Is(err, errSignedLeak) || errors.Is(err, errSignedCert) || errors.Is(err, errPGPSigned) ||
		errors.Is(err, errUncheckable) || errors.Is(err, errFileNamesOwner) || errors.Is(err, errRightsProtected) || errors.Is(err, errUnreadable) ||
		errors.Is(err, errTooManyParts) {
		return nil, nil, Rejected{err.Error()}
	}
	if err != nil {
		return nil, nil, err
	}
	head := s.Header(top)
	if s.found && r.cfg.LeakPolicy == LeakBlock {
		return nil, nil, Rejected{"the reply names your private address in its text, or your name in a quote line, remove it from the quote or signature and send again"}
	}
	if s.found {
		r.log.Info("private address removed from reply text")
	}
	return head, body, nil
}

// ownerNames are the display names the owner's own mail app puts on this
// reply. The same app writes them into quote lines such as
// "On Monday, Name <address> wrote:".
func ownerNames(msg *Message) []string {
	var names []string
	for _, k := range []string{"From", "Sender", "Reply-To"} {
		list, err := mail.ParseAddressList(msg.Header.Get(k))
		if err != nil {
			continue
		}
		for _, a := range list {
			if a.Name != "" {
				names = append(names, DisplayName(a))
			}
		}
	}
	return names
}

// isOwner reports whether addr may answer as any support address.
func (r *Relay) isOwner(addr string) bool {
	return group{owners: r.allOwners()}.has(addr)
}

func firstID(v string) string {
	if ids := MessageIDs(v); len(ids) > 0 {
		return ids[0]
	}
	return ""
}

func reverse(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

// automatic reports whether the message says it was sent by a program: an
// Auto-Submitted keyword other than "no" (RFC 3834 section 5), Precedence
// bulk, junk or list (RFC 3834 section 3.1.8), or an X-Autoreply or
// X-Autorespond header.
func automatic(msg *Message) bool {
	for _, v := range msg.Header.Values("Auto-Submitted") {
		kw, _, _ := strings.Cut(v, ";")
		if kw = strings.ToLower(strings.TrimSpace(kw)); kw != "" && kw != "no" {
			return true
		}
	}
	for _, v := range msg.Header.Values("Precedence") {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "bulk", "junk", "list":
			return true
		}
	}
	for _, k := range []string{"X-Autoreply", "X-Autorespond"} {
		if strings.TrimSpace(msg.Header.Get(k)) != "" {
			return true
		}
	}
	return false
}

// deliveryReport reports whether the message is a delivery status
// notification or a read receipt: multipart/report with report-type
// delivery-status or disposition-notification (RFC 6522).
func deliveryReport(msg *Message) bool {
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/report" {
		return false
	}
	switch strings.ToLower(params["report-type"]) {
	case "delivery-status", "disposition-notification":
		return true
	}
	return false
}

// senderKey picks the count a message's hourly limits go by, and reports
// whether the message proved no domain. Only a domain the edge proved may
// hold a shared count, or a sender could name a big provider's domain and
// use up that provider's hour for everyone:
//   - DMARC pass proves the From domain (RFC 9989), so that is the key,
//     but only when the header.from Cloudflare checked is that same domain.
//   - Else SPF pass proves the envelope sender's domain (RFC 7208), but
//     only when the smtp.mailfrom Cloudflare checked is that same domain.
//   - Anything else proved no domain. Its From domain and Reply-To are the
//     sender's own choice and cost nothing to change, so it is keyed by
//     the network it connected from (senderNet), which the sender can't
//     choose. It gets the lower DMARC-fail limit.
//
// This follows M3AAWG practice of limiting inbound mail by connecting
// address, and Stalwart's inbound throttle keys (RemoteIp for any mail,
// SenderDomain for a named domain), crates/common/src/config/smtp/queue.rs.
func (r *Relay) senderKey(msg *Message, envFrom, from string) (key, org string, unproven bool) {
	if dmarc, checked := edgeResult(msg, "dmarc", "header.from"); dmarc == "pass" {
		if d := domainOf(from); d != "" && domainOf(checked) == d {
			org = registrable(d)
			return r.store.Index("sender-domain", org), org, false
		}
	}
	env := domainOf(strings.Trim(strings.TrimSpace(envFrom), "<>"))
	if spf, checked := edgeResult(msg, "spf", "smtp.mailfrom"); spf == "pass" && env != "" {
		if domainOf(checked) == env {
			org = registrable(env)
			return r.store.Index("sender-domain", org), org, false
		}
	}
	return r.store.Index("sender-net", senderNet(msg)), "", true
}

// registrable is the domain one party registered, the public suffix and one
// label more (golang.org/x/net/publicsuffix, the organizational domain of
// RFC 7489 section 3.2): mail.shop.example and x.shop.example are both
// shop.example. Anyone can make up subdomains of their own domain, so the
// limits that count senders count this. A domain that is itself a public
// suffix, or doesn't convert, stands for itself.
func registrable(d string) string {
	d = domainKey(d)
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

// senderNet is the network the sending server connected from, as
// Cloudflare's own Received line shows it: the /24 for IPv4 and the /64 for
// IPv6, the blocks one sender usually holds whole. Mail without that line
// shares one count, so leaving it out gives no fresh hour.
func senderNet(msg *Message) string {
	ip, _, ok := cloudflareClient(msg)
	if !ok {
		return "unknown"
	}
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	if p, err := ip.Prefix(bits); err == nil {
		return p.String()
	}
	return "unknown"
}

// domainOf is the lower-case domain of an address, or of a bare domain.
func domainOf(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if _, d, ok := strings.Cut(addr, "@"); ok {
		addr = d
	}
	return strings.TrimSuffix(addr, ".")
}

// underDomainLimit applies the hourly caps per sender domain, or per
// network for mail that proved no domain (see senderKey). Like
// the per-customer cap it is temporary (ErrBusy), so the sending server tries
// again later and nothing is lost.
func (r *Relay) underDomainLimit(ctx context.Context, key string, unproven bool) error {
	check := func(kind, key string, limit int, what string) error {
		if limit <= 0 {
			return nil
		}
		n, err := r.store.CountEvents(ctx, kind, key, r.now().Add(-time.Hour))
		if err != nil {
			return err
		}
		if n >= limit {
			r.log.Warn("sender over hourly limit", "which", what, "limit", limit)
			return ErrBusy
		}
		return nil
	}
	if unproven {
		if err := check(eventDMARCFail, key, r.cfg.DMARCFailRatePerHour, "network"); err != nil {
			return err
		}
		// All mail that proved no domain together counts as one sender, so
		// spreading it over many networks gives no more than one domain's hour.
		if err := check(eventUnproven, "", r.cfg.DomainRatePerHour, "unproven"); err != nil {
			return err
		}
	}
	return check(eventDomain, key, r.cfg.DomainRatePerHour, "all")
}

// countHeld counts a held mail against the sender's hourly limits, as a
// forward would be, so holding never lets a sender send more.
func (r *Relay) countHeld(ctx context.Context, res Result, customerKey, domainKey string, unproven bool) {
	if res != Held {
		return
	}
	if r.cfg.RatePerHour > 0 {
		if err := r.store.AddEvent(ctx, eventInbound, customerKey); err != nil {
			r.log.Error("count customer message", "err", redact.Err(err))
		}
	}
	r.countDomain(ctx, domainKey, unproven)
}

func (r *Relay) countDomain(ctx context.Context, key string, unproven bool) {
	if r.cfg.DomainRatePerHour > 0 {
		if err := r.store.AddEvent(ctx, eventDomain, key); err != nil {
			r.log.Error("count sender domain message", "err", redact.Err(err))
		}
	}
	if unproven && r.cfg.DMARCFailRatePerHour > 0 {
		if err := r.store.AddEvent(ctx, eventDMARCFail, key); err != nil {
			r.log.Error("count sender domain message", "err", redact.Err(err))
		}
	}
	if unproven && r.cfg.DomainRatePerHour > 0 {
		if err := r.store.AddEvent(ctx, eventUnproven, ""); err != nil {
			r.log.Error("count unproven message", "err", redact.Err(err))
		}
	}
}
