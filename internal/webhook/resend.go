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

// Tolerance is how far a Resend (Standard Webhooks) timestamp may be from
// the server clock. Five minutes is the tolerance the Standard Webhooks and
// Svix libraries use.
const Tolerance = 5 * time.Minute

// Secret is a Resend webhook signing secret as Resend shows it: whsec_
// followed by base64.
type Secret []byte

// ParseSecret decodes a whsec_ secret. The HMAC key is the base64 part
// after the prefix (https://docs.svix.com/receiving/verifying-payloads/how-manual).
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

// Verify checks a Standard Webhooks signature, the scheme Resend uses
// through Svix, and returns the event id.
//
// Sources: https://www.resend.com/docs/webhooks/verify-webhooks-requests.md
// and https://docs.svix.com/receiving/verifying-payloads/how-manual. The
// headers are svix-id, svix-timestamp and svix-signature (webhook-id and
// friends are accepted too). The signed content is id.timestamp.body on the
// raw body bytes. The signature header is a space-separated list of
// version,signature pairs, so a rotated secret can send two, and one v1
// match is enough.
func Verify(key Secret, h http.Header, body []byte, now time.Time) (string, error) {
	get := func(name string) string {
		if v := h.Get("svix-" + name); v != "" {
			return v
		}
		return h.Get("webhook-" + name)
	}
	id, ts, sigs := get("id"), get("timestamp"), get("signature")
	if id == "" || ts == "" || sigs == "" || len(ts) > 20 {
		return "", ErrSignature
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return "", ErrSignature
	}
	if !fresh(now, sec, Tolerance) {
		return "", ErrStale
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
//
// Source: https://resend.com/docs/dashboard/webhooks/event-types.md and the
// pages it links per event, such as https://resend.com/docs/webhooks/emails/bounced.
// data.message_id is the RFC Message-ID header
// (https://resend.com/changelog/message-id-for-sent-emails).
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
		Suppressed *struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"suppressed"`
		Failed *struct {
			Reason string `json:"reason"`
		} `json:"failed"`
	} `json:"data"`
}

// Parse turns one Resend event body into a DeliveryEvent. Event types the
// relay does not act on come back with Kind "" and no error.
//
// email.bounced is sent when the receiving server refused the mail. Only a
// bounce.type of Permanent stops the address. Any other type, Temporary or
// Transient (the name SES uses underneath) or one Resend adds later, is
// only counted.
//
// An event whose data.to holds more than one address stops no one. A reply
// with people on Cc goes out as one transaction, and the event does not say
// which recipient it is about, the same reason a delivery report to a
// bounce address without a recipient tag acts on no one (internal/relay).
func Parse(body []byte) (relay.DeliveryEvent, error) {
	var e resendEvent
	if err := json.Unmarshal(body, &e); err != nil {
		return relay.DeliveryEvent{}, ErrMalformed
	}
	ev := relay.DeliveryEvent{From: e.Data.From, To: recipients(e.Data.To...), MessageID: msgID(e.Data.MessageID)}
	switch e.Type {
	case "email.bounced":
		ev.Kind = relay.EventBounced
		if b := e.Data.Bounce; b != nil {
			ev.Detail = detail(b.Type, b.SubType, b.Message)
			ev.Permanent = strings.EqualFold(strings.TrimSpace(b.Type), "Permanent")
		}
	case "email.complained":
		ev.Kind = relay.EventComplained
		ev.Permanent = true
	case "email.suppressed":
		ev.Kind = relay.EventSuppressed
		ev.Permanent = true
		if s := e.Data.Suppressed; s != nil {
			ev.Detail = detail(s.Type)
		}
	case "email.delivery_delayed":
		ev.Kind = relay.EventDelayed
	case "email.failed":
		ev.Kind = relay.EventFailed
		if f := e.Data.Failed; f != nil {
			ev.Detail = detail(f.Reason)
		}
	case "email.delivered":
		ev.Kind = relay.EventDelivered
	}
	if ev.Permanent && len(ev.To) > 1 {
		ev.Permanent = false
		ev.Detail = detail("sent to more than one recipient in one transaction, so it can't say which one, and stops no one.", ev.Detail)
	}
	return ev, nil
}

func (r *Receiver) receiveResend(h http.Header, body []byte) (Batch, error) {
	id, err := Verify(r.resendKey, h, body, r.now())
	if err != nil {
		return Batch{}, err
	}
	if !eventID(id) {
		return Batch{}, ErrSignature
	}
	ev, err := Parse(body)
	if err != nil {
		return Batch{}, err
	}
	return Batch{Events: []Event{{ID: Resend + ":" + id, Event: ev}}}, nil
}
