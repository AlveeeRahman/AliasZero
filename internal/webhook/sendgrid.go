package webhook

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// SendGridWindow is how far the SendGrid signed timestamp may be from the
// server clock. SendGrid documents no window. Ten minutes stops a captured
// request from being replayed later and leaves room for a slow delivery.
const SendGridWindow = 10 * time.Minute

// SendGridArg is the unique argument AliasZero sends with each mail through
// SendGrid, in X-SMTPAPI: {"unique_args":{"aliaszero_msgid":"..."}}, holding
// the outward Message-ID without angle brackets. SendGrid returns unique
// arguments as top-level fields of each event.
const SendGridArg = "aliaszero_msgid"

// The SendGrid Event Webhook signature headers.
const (
	sendgridSignature = "X-Twilio-Email-Event-Webhook-Signature"
	sendgridTimestamp = "X-Twilio-Email-Event-Webhook-Timestamp"
)

// ParseSendGridKey reads the Event Webhook verification key as the SendGrid
// console shows it: base64 of a DER (PKIX) ECDSA P-256 public key, the form
// SendGrid's own helper decodes with x509.ParsePKIXPublicKey
// (https://github.com/sendgrid/sendgrid-go/blob/main/helpers/eventwebhook/eventwebhook.go).
// A PEM block's BEGIN and END lines are dropped, so a key pasted in that form
// works too.
func ParseSendGridKey(s string) (*ecdsa.PublicKey, error) {
	var b64 strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, "-----") {
			b64.WriteString(line)
		}
	}
	der, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, errors.New("sendgrid verification key is not base64")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("sendgrid verification key is not a public key")
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("sendgrid verification key is not an ECDSA P-256 key")
	}
	return k, nil
}

// SendGridDigest is what SendGrid signs: SHA-256 of the timestamp header
// value followed by the raw body.
func SendGridDigest(ts string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(ts))
	h.Write(body)
	return h.Sum(nil)
}

// VerifySendGrid checks the Signed Event Webhook headers.
//
// Source: https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/getting-started-event-webhook-security-features.
// The signature is base64 of an ASN.1 (r, s) ECDSA signature over SHA-256 of
// the timestamp and the payload as raw bytes. The page warns that turning the
// bytes into JSON and back can drop characters the signature covers, so this
// runs on the body exactly as read.
func VerifySendGrid(key *ecdsa.PublicKey, h http.Header, body []byte, now time.Time) error {
	sig, ts := h.Get(sendgridSignature), h.Get(sendgridTimestamp)
	if sig == "" || ts == "" || len(ts) > 20 || len(sig) > 512 {
		return ErrSignature
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrSignature
	}
	der, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || !ecdsa.VerifyASN1(key, SendGridDigest(ts, body), der) {
		return ErrSignature
	}
	if !fresh(now, sec, SendGridWindow) {
		return ErrStale
	}
	return nil
}

// sendgridEvent is the part of one SendGrid event the relay uses.
//
// Source: https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/event.
// SendGrid events name no From.
type sendgridEvent struct {
	Email     string `json:"email"`
	Event     string `json:"event"`
	ID        string `json:"sg_event_id"`
	SMTPID    string `json:"smtp-id"`
	Type      string `json:"type"`
	Reason    string `json:"reason"`
	Status    string `json:"status"`
	Response  string `json:"response"`
	AliasZero string `json:"aliaszero_msgid"`
}

// sendgridDropped lists the dropped reasons that mean SendGrid will not
// send to the address: it bounced before, unsubscribed, reported spam, or is
// not a valid address. Other reasons, such as Expired or a template error,
// are about the message.
var sendgridDropped = map[string]bool{
	"bounced address":        true,
	"unsubscribed address":   true,
	"spam reporting address": true,
	"invalid":                true,
}

// parseSendGrid turns one SendGrid event into a DeliveryEvent.
//
// A bounce with type "bounce" is a hard bounce, a permanent refusal. type
// "blocked" is what SendGrid calls a soft bounce, a temporary one, so it is
// only counted. deferred means SendGrid tries again. spamreport is a spam
// complaint.
func parseSendGrid(e sendgridEvent) relay.DeliveryEvent {
	ev := relay.DeliveryEvent{To: recipients(e.Email)}
	// AliasZero's own unique argument comes first and smtp-id is only the
	// fallback, the same order django-anymail uses for its own argument.
	if ev.MessageID = msgID(e.AliasZero); ev.MessageID == "" {
		ev.MessageID = msgID(e.SMTPID)
	}
	switch e.Event {
	case "bounce":
		ev.Kind = relay.EventBounced
		ev.Permanent = !strings.EqualFold(e.Type, "blocked")
		ev.Detail = detail(e.Type, e.Status, e.Reason)
	case "dropped":
		ev.Detail = detail(e.Reason)
		if sendgridDropped[strings.ToLower(strings.TrimSpace(e.Reason))] {
			ev.Kind, ev.Permanent = relay.EventSuppressed, true
		} else {
			ev.Kind = relay.EventFailed
		}
	case "deferred":
		ev.Kind = relay.EventDelayed
		ev.Detail = detail(e.Response)
	case "delivered":
		ev.Kind = relay.EventDelivered
	case "spamreport":
		ev.Kind, ev.Permanent = relay.EventComplained, true
	}
	return ev
}

// receiveSendGrid checks the signature and reads the array of events. Each
// element is its own event with its own id. An element that is not a valid
// event is skipped and counted, so one bad element does not hold back the
// rest.
func (r *Receiver) receiveSendGrid(h http.Header, body []byte) (Batch, error) {
	if err := VerifySendGrid(r.sendgridKey, h, body, r.now()); err != nil {
		return Batch{}, err
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return Batch{}, ErrMalformed
	}
	var b Batch
	for _, el := range raw {
		var e sendgridEvent
		if err := json.Unmarshal(el, &e); err != nil || !eventID(e.ID) || e.Event == "" {
			b.Skipped++
			continue
		}
		b.Events = append(b.Events, Event{ID: SendGrid + ":" + e.ID, Event: parseSendGrid(e)})
	}
	return b, nil
}
