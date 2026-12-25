package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// MailgunWindow is how far a Mailgun timestamp may be from the server clock.
// Mailgun retries a webhook that got no 2xx answer for about 8 hours, and
// its documentation does not say whether a retry is signed again, so the
// window covers the whole retry schedule. A token is used once, and tokens
// are kept in the database, so the wide window lets no request be replayed.
const MailgunWindow = 9 * time.Hour

// Tokens remembers one-time values across restarts. *store.Store is one:
// FirstTime records key and reports whether it was new, Forget removes it.
type Tokens interface {
	FirstTime(ctx context.Context, key string) (bool, error)
	Forget(ctx context.Context, key string) error
}

// mailgunTokenKey is the key a Mailgun token is remembered by. The token
// is hashed, so the key has a fixed length.
func mailgunTokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "mailgun-token:" + hex.EncodeToString(sum[:])
}

// ParseMailgunKey checks a Mailgun HTTP webhook signing key. It is used as
// the HMAC key exactly as Mailgun shows it.
func ParseMailgunKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) < 16 || strings.ContainsAny(s, " \t\r\n") {
		return nil, errors.New("mailgun webhook signing key must be at least 16 characters with no spaces")
	}
	return []byte(s), nil
}

// MailgunSign is Mailgun's signature: hex of HMAC-SHA256(key, timestamp +
// token), with no separator.
func MailgunSign(key []byte, timestamp, token string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(timestamp + token))
	return hex.EncodeToString(m.Sum(nil))
}

// mailgunSignature is the signature object of a Mailgun webhook body.
// Mailgun sends timestamp as a string, and a number is accepted too.
type mailgunSignature struct {
	Timestamp json.RawMessage `json:"timestamp"`
	Token     string          `json:"token"`
	Signature string          `json:"signature"`
}

// mailgunEventData is the part of Mailgun's event-data the relay uses.
//
// Source: https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/webhook-payloads
type mailgunEventData struct {
	Event     string `json:"event"`
	ID        string `json:"id"`
	Severity  string `json:"severity"`
	Reason    string `json:"reason"`
	Recipient string `json:"recipient"`
	Message   struct {
		Headers struct {
			MessageID string `json:"message-id"`
			From      string `json:"from"`
		} `json:"headers"`
	} `json:"message"`
	DeliveryStatus struct {
		Code        json.RawMessage `json:"code"`
		Message     string          `json:"message"`
		Description string          `json:"description"`
		BounceType  string          `json:"bounce-type"`
	} `json:"delivery-status"`
	Reject struct {
		Reason string `json:"reason"`
	} `json:"reject"`
}

// mailgunBody is a Mailgun webhook body: {"signature": {...},
// "event-data": {...}}. When event-data is missing, the event fields are read
// from the top level next to the signature, the flatter shape.
type mailgunBody struct {
	Signature *mailgunSignature `json:"signature"`
	EventData *mailgunEventData `json:"event-data"`
	mailgunEventData
}

// parseMailgun turns Mailgun event data into a DeliveryEvent.
//
// event "failed" with severity "permanent" covers hard bounces, messages
// that hit their retry limit, addresses already on a Mailgun suppression
// list and refusals by the receiving provider
// (https://documentation.mailgun.com/docs/mailgun/user-manual/events/event-types).
// Only the ones that say the address is bad stop it: a hard bounce
// (delivery-status bounce-type "hard", or reason "bounce") and an address
// Mailgun already suppresses (reason "suppress-bounce", "suppress-complaint"
// or "suppress-unsubscribe"). The rest are counted as failed. severity
// "temporary" means Mailgun tries again, so it is a delay. "complained" is a
// spam complaint. "rejected" means Mailgun refused to send the message at
// all, which says nothing about the address.
func parseMailgun(d mailgunEventData) relay.DeliveryEvent {
	ev := relay.DeliveryEvent{
		From:      d.Message.Headers.From,
		To:        recipients(d.Recipient),
		MessageID: msgID(d.Message.Headers.MessageID),
	}
	reason := strings.ToLower(strings.TrimSpace(d.Reason))
	ds := d.DeliveryStatus
	switch d.Event {
	case "failed":
		ev.Detail = detail(d.Severity, reason, rawText(ds.Code), ds.Description, ds.Message)
		switch {
		case !strings.EqualFold(d.Severity, "permanent"):
			ev.Kind = relay.EventDelayed
		case strings.HasPrefix(reason, "suppress-"):
			ev.Kind, ev.Permanent = relay.EventSuppressed, true
		case strings.EqualFold(ds.BounceType, "hard") || reason == "bounce":
			ev.Kind, ev.Permanent = relay.EventBounced, true
		default:
			ev.Kind = relay.EventFailed
		}
	case "complained":
		ev.Kind, ev.Permanent = relay.EventComplained, true
	case "rejected":
		ev.Kind = relay.EventFailed
		ev.Detail = detail("rejected", d.Reject.Reason)
	case "delivered":
		ev.Kind = relay.EventDelivered
	}
	return ev
}

// receiveMailgun checks and reads a Mailgun webhook.
//
// Source: https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/securing-webhooks.
// The signature is hex HMAC-SHA256, keyed with the HTTP webhook signing key
// (not the API key), over timestamp + token. It sits inside the JSON body
// and does not cover the event data, so a signature seen once must not be
// honoured again: the token is recorded in the database and a second use
// refused, as the page suggests, and the timestamp must be within
// MailgunWindow. The relay also dedupes on the event id. A token whose
// request failed is forgotten, so Mailgun's retry of it is taken.
func (r *Receiver) receiveMailgun(ctx context.Context, body []byte) (Batch, error) {
	var b mailgunBody
	if err := json.Unmarshal(body, &b); err != nil {
		return Batch{}, ErrMalformed
	}
	sig := b.Signature
	if sig == nil || sig.Token == "" || sig.Signature == "" || len(sig.Token) > 256 {
		return Batch{}, ErrSignature
	}
	ts := strings.Trim(string(sig.Timestamp), `"`)
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(ts) > 20 {
		return Batch{}, ErrSignature
	}
	got, err := hex.DecodeString(sig.Signature)
	want, _ := hex.DecodeString(MailgunSign(r.mailgunKey, ts, sig.Token))
	if err != nil || !hmac.Equal(got, want) {
		return Batch{}, ErrSignature
	}
	if !fresh(r.now(), sec, MailgunWindow) {
		return Batch{}, ErrStale
	}
	d := b.EventData
	if d == nil {
		d = &b.mailgunEventData
	}
	if d.Event == "" {
		return Batch{}, ErrMalformed
	}
	id := d.ID
	if !eventID(id) {
		// No event id: the token is unique to this request.
		id = "token:" + sig.Token
	}
	key := mailgunTokenKey(sig.Token)
	if !r.inFlight.begin(key) {
		// The same request is being handled right now.
		return Batch{}, ErrBusy
	}
	first, err := r.tokens.FirstTime(ctx, key)
	if err != nil {
		r.inFlight.end(key)
		return Batch{}, ErrBusy
	}
	if !first {
		r.inFlight.end(key)
		return Batch{}, ErrReplay
	}
	return Batch{
		Events: []Event{{ID: Mailgun + ":" + id, Event: parseMailgun(*d)}},
		done: func(settled bool) {
			defer r.inFlight.end(key)
			if !settled {
				_ = r.tokens.Forget(context.WithoutCancel(ctx), key)
			}
		},
	}, nil
}

// inFlight is the set of Mailgun tokens whose request has no answer yet. It
// holds only requests being handled, never a record of what was seen.
type inFlight struct {
	mu   sync.Mutex
	keys map[string]bool
}

func (f *inFlight) begin(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keys[key] {
		return false
	}
	if f.keys == nil {
		f.keys = map[string]bool{}
	}
	f.keys[key] = true
	return true
}

func (f *inFlight) end(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.keys, key)
}

// rawText is a JSON string or number as text, "" for null.
func rawText(v json.RawMessage) string {
	if s := string(v); s != "null" {
		return strings.Trim(s, `"`)
	}
	return ""
}
