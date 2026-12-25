// Package webhook reads delivery events that a mail provider posts after it
// accepted a message: bounces, spam complaints, suppressions and the like.
// It checks the request the way each provider documents, then turns each
// event into a provider-neutral relay.DeliveryEvent.
//
// Every request must also carry HTTP Basic auth with the user name
// "aliaszero" and the configured password. Postmark signs nothing, so for
// Postmark this is the only check. For the others it is a second layer on
// top of the provider's own signature. django-anymail uses the same shared
// basic-auth secret for every provider it supports.
package webhook

import (
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// The services a Receiver can take events from.
const (
	Resend   = "resend"
	Postmark = "postmark"
	Mailgun  = "mailgun"
	SendGrid = "sendgrid"
)

// MaxBody is the largest event body read. SendGrid posts many events in
// one array, so this is larger than one event needs.
const MaxBody = 1 << 20

// User is the Basic auth user name every request must carry.
const User = "aliaszero"

// MinPassword is the shortest password accepted.
const MinPassword = 32

// maxDetail bounds the provider's reason kept for the log.
const maxDetail = 300

var (
	// ErrSignature means the request is not signed with the configured
	// key, or its signature headers or fields are missing.
	ErrSignature = errors.New("bad webhook signature")
	// ErrStale means the signed timestamp is too far from the server clock.
	ErrStale = errors.New("webhook timestamp too far from the server clock")
	// ErrMalformed means the body is not the provider's event format.
	ErrMalformed = errors.New("malformed webhook body")
	// ErrReplay means a signature was used before (Mailgun's token).
	ErrReplay = errors.New("webhook signature used before")
	// ErrBusy means the same token is being handled right now, or the
	// record of used tokens could not be read. The provider should try
	// again later.
	ErrBusy = errors.New("webhook replay check busy")
)

// Event is one delivery event and the id the relay dedupes it on. The id
// starts with the service name, so ids from two providers never collide.
type Event struct {
	ID    string
	Event relay.DeliveryEvent
}

// Batch is what one request carried. Postmark, Resend and Mailgun post one
// event per request. SendGrid posts an array.
type Batch struct {
	Events []Event
	// Skipped counts array elements that were not valid events. They are
	// left out so the rest of the batch is still handled.
	Skipped int
	done    func(settled bool)
}

// Done ends the request. settled is false when the relay failed and the
// provider will send the request again, so a one-time token it carried
// may be used again.
func (b Batch) Done(settled bool) {
	if b.done != nil {
		b.done(settled)
	}
}

// Receiver checks and reads one service's webhook requests.
type Receiver struct {
	service string
	// macKey is a random key made at start. User name and password are
	// compared as HMACs under it, so the comparison takes the same time
	// whatever their length. Nothing derived from the password is stored
	// or leaves the process.
	macKey  [32]byte
	userMAC []byte
	passMAC []byte

	resendKey   Secret
	mailgunKey  []byte
	sendgridKey *ecdsa.PublicKey
	tokens      Tokens
	inFlight    inFlight

	// Now is the clock, time.Now when nil.
	Now func() time.Time
}

// New makes a Receiver for service. password is the Basic auth password.
// signingKey is the provider's key as its console shows it: required for
// resend, mailgun and sendgrid, and refused for postmark, which has none.
// tokens is where Mailgun's one-time tokens are recorded, required for
// mailgun and unused by the others.
func New(service, password, signingKey string, tokens Tokens) (*Receiver, error) {
	if len(password) < MinPassword || strings.ContainsAny(password, " \t\r\n") {
		return nil, fmt.Errorf("webhook password must be at least %d characters with no spaces", MinPassword)
	}
	r := &Receiver{service: service}
	if _, err := rand.Read(r.macKey[:]); err != nil {
		return nil, err
	}
	r.userMAC, r.passMAC = r.mac(User), r.mac(password)
	signingKey = strings.TrimSpace(signingKey)
	var err error
	switch service {
	case Resend:
		r.resendKey, err = ParseSecret(signingKey)
	case Mailgun:
		r.mailgunKey, err = ParseMailgunKey(signingKey)
		if err == nil && tokens == nil {
			err = errors.New("mailgun needs a place to record its one-time tokens")
		}
		r.tokens = tokens
	case SendGrid:
		r.sendgridKey, err = ParseSendGridKey(signingKey)
	case Postmark:
		if signingKey != "" {
			err = errors.New("postmark signs nothing, so it takes no signing key")
		}
	default:
		err = fmt.Errorf("unknown webhook service %q", service)
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Service is the configured service name.
func (r *Receiver) Service() string { return r.service }

func (r *Receiver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Receiver) mac(s string) []byte {
	m := hmac.New(sha256.New, r.macKey[:])
	m.Write([]byte(s))
	return m.Sum(nil)
}

// Authorized reports whether req carries Basic auth with User and the
// password. Both sides are compared as HMACs under a key made at start, so
// the comparison takes the same time whatever their length and however many
// bytes match.
func (r *Receiver) Authorized(req *http.Request) bool {
	u, p, ok := req.BasicAuth()
	match := subtle.ConstantTimeCompare(r.mac(u), r.userMAC) & subtle.ConstantTimeCompare(r.mac(p), r.passMAC)
	return ok && match == 1
}

// Receive checks the request and reads its events. Resend's and SendGrid's
// signatures cover the exact body bytes and are checked before any JSON is
// read. Postmark signs nothing. Mailgun's signature is a field of the JSON
// body and covers only its timestamp and token, not the event data, so its
// token is used once (receiveMailgun). The caller must call Done on the
// batch when err is nil.
func (r *Receiver) Receive(ctx context.Context, h http.Header, body []byte) (Batch, error) {
	switch r.service {
	case Resend:
		return r.receiveResend(h, body)
	case Postmark:
		return receivePostmark(h, body)
	case Mailgun:
		return r.receiveMailgun(ctx, body)
	case SendGrid:
		return r.receiveSendGrid(h, body)
	}
	return Batch{}, ErrSignature
}

// msgID returns id as a Message-ID in angle brackets, or "" when id is not
// one (RFC 5322 section 3.6.4: printable ASCII with an @, no spaces).
// Providers give it with or without the brackets.
func msgID(id string) string {
	id = strings.TrimSpace(id)
	id = strings.TrimSuffix(strings.TrimPrefix(id, "<"), ">")
	if id == "" || len(id) > 990 || !strings.Contains(id, "@") {
		return ""
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; c <= ' ' || c >= 0x7f || c == '<' || c == '>' {
			return ""
		}
	}
	return "<" + id + ">"
}

// eventID checks a provider's event id: printable, not empty, not huge.
func eventID(id string) bool {
	if id == "" || len(id) > 256 || !utf8.ValidString(id) {
		return false
	}
	for _, c := range id {
		if c < ' ' || c == 0x7f {
			return false
		}
	}
	return true
}

// detail joins the non-empty parts of a provider's reason and bounds it.
// The relay masks addresses in it before it reaches the log.
func detail(parts ...string) string {
	var keep []string
	for _, p := range parts {
		if p = strings.Join(strings.Fields(p), " "); p != "" {
			keep = append(keep, p)
		}
	}
	d := strings.Join(keep, " ")
	if len(d) > maxDetail {
		d = d[:maxDetail]
		for !utf8.ValidString(d) {
			d = d[:len(d)-1]
		}
	}
	return d
}

// recipients keeps the non-empty addresses.
func recipients(list ...string) []string {
	var out []string
	for _, a := range list {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func fresh(now time.Time, sec int64, window time.Duration) bool {
	d := now.Sub(time.Unix(sec, 0))
	return d <= window && d >= -window
}
