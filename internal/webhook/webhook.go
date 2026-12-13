// Package webhook reads delivery events that a mail provider posts after it
// accepted a message: bounces, spam complaints and the like. It checks the
// Standard Webhooks signature that Resend (through Svix) uses, and turns the
// event into a provider-neutral relay.DeliveryEvent.
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// MaxBody is the largest event body read. Events are a few kilobytes.
const MaxBody = 256 << 10

// Tolerance is how far the signed timestamp may be from the server clock.
const Tolerance = 5 * time.Minute

// ErrSignature means the event is not signed with the configured secret, or
// the signature is too old.
var ErrSignature = errors.New("bad webhook signature")

// Secret is a webhook signing secret as the provider shows it: whsec_
// followed by base64.
type Secret []byte

// ParseSecret decodes a whsec_ secret.
func ParseSecret(s string) (Secret, error) {
	b64, ok := strings.CutPrefix(strings.TrimSpace(s), "whsec_")
	if !ok {
		return nil, errors.New("webhook secret must start with whsec_")
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(key) < 16 {
		return nil, errors.New("webhook secret is not valid base64 after whsec_, or is too short")
	}
	return key, nil
}

// Sign is the v1 signature over id, timestamp and body: base64 of
// HMAC-SHA256(key, id + "." + timestamp + "." + body).
func Sign(key Secret, id, ts string, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + ts + "."))
	m.Write(body)
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Verify checks the svix-id, svix-timestamp and svix-signature headers
// (webhook-id and friends are accepted too) and returns the event id.
func Verify(key Secret, h http.Header, body []byte, now time.Time) (string, error) {
	get := func(name string) string {
		if v := h.Get("svix-" + name); v != "" {
			return v
		}
		return h.Get("webhook-" + name)
	}
	id, ts, sigs := get("id"), get("timestamp"), get("signature")
	if id == "" || ts == "" || sigs == "" {
		return "", ErrSignature
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return "", ErrSignature
	}
	if d := now.Sub(time.Unix(sec, 0)); d > Tolerance || d < -Tolerance {
		return "", ErrSignature
	}
	want := []byte(Sign(key, id, ts, body))
	for _, s := range strings.Fields(sigs) {
		v, sig, ok := strings.Cut(s, ",")
		if ok && v == "v1" && hmac.Equal([]byte(sig), want) {
			return id, nil
		}
	}
	return "", ErrSignature
}

// resendEvent is the part of a Resend event the relay uses.
type resendEvent struct {
	Type string `json:"type"`
	Data struct {
		From      string   `json:"from"`
		To        []string `json:"to"`
		MessageID string   `json:"message_id"`
		Bounce    *struct {
			Type    string `json:"type"`
			SubType string `json:"subType"`
			Message string `json:"message"`
		} `json:"bounce"`
	} `json:"data"`
}

// Parse turns a Resend event body into a DeliveryEvent. Event types the
// relay does not act on come back with Kind "" and no error.
func Parse(body []byte) (relay.DeliveryEvent, error) {
	var e resendEvent
	if err := json.Unmarshal(body, &e); err != nil {
		return relay.DeliveryEvent{}, errors.New("event is not valid JSON")
	}
	ev := relay.DeliveryEvent{From: e.Data.From, To: e.Data.To, MessageID: e.Data.MessageID}
	switch e.Type {
	case "email.bounced":
		ev.Kind = relay.EventBounced
		// Resend sends email.bounced for permanent refusals. A bounce that
		// says it is transient is only counted.
		ev.Permanent = true
		if b := e.Data.Bounce; b != nil {
			ev.Detail = strings.TrimSpace(b.SubType + " " + b.Message)
			if strings.EqualFold(b.Type, "Transient") {
				ev.Permanent = false
			}
		}
	case "email.complained":
		ev.Kind = relay.EventComplained
		ev.Permanent = true
	case "email.suppressed":
		ev.Kind = relay.EventSuppressed
		ev.Permanent = true
	case "email.delivery_delayed":
		ev.Kind = relay.EventDelayed
	case "email.failed":
		ev.Kind = relay.EventFailed
	case "email.delivered":
		ev.Kind = relay.EventDelivered
	}
	return ev, nil
}
