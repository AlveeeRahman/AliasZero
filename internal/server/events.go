package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/webhook"
)

// EventHandler takes the mail provider's delivery events. id is the event
// id the handler dedupes on. *relay.Relay is one.
type EventHandler interface {
	HandleDeliveryEvent(ctx context.Context, id string, ev relay.DeliveryEvent) error
}

// events takes one webhook request from the configured mail provider.
//
// The order is the one /inbound uses: credentials first, then the body read
// against the shared budget for unchecked bodies, then the provider's own
// check (webhook.Receiver.Receive says what each one covers). A failed check
// counts toward the per-source limit of failures.
//
// Answers: 401 for bad credentials, a bad signature or a stale timestamp,
// 404 for another service's path, 413 for a body over webhook.MaxBody, 400
// for a body that is not the provider's format (406 for Mailgun, which
// stops retrying only on 406, and 200 for a SendGrid body whose signature
// is good, which SendGrid would retry for a long time), 500 when the relay
// could not record an event so the provider sends it again, and 200
// otherwise, also for event types the relay ignores so the provider does
// not retry them.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if !s.Webhook.Authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="aliaszero events", charset="UTF-8"`)
		s.failed(w, r, http.StatusUnauthorized, map[string]string{"error": "bad credentials"})
		return
	}
	service := s.Webhook.Service()
	if r.PathValue("service") != service {
		s.reply(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if r.ContentLength > webhook.MaxBody {
		s.reply(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
		return
	}
	body, taken, err := s.readLimited(w, r, webhook.MaxBody)
	defer s.give(taken)
	var tooBig *http.MaxBytesError
	switch {
	case errors.Is(err, errBusy):
		w.Header().Set("Retry-After", "30")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
		return
	case errors.As(err, &tooBig):
		s.reply(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
		return
	case err != nil:
		w.Header().Set("Retry-After", "60")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "body not received in time"})
		return
	}

	batch, err := s.Webhook.Receive(r.Context(), r.Header, body)
	malformed := http.StatusBadRequest
	if service == webhook.Mailgun {
		malformed = http.StatusNotAcceptable
	}
	switch {
	case errors.Is(err, webhook.ErrStale):
		s.failed(w, r, http.StatusUnauthorized, map[string]string{"error": "stale request"})
		return
	case errors.Is(err, webhook.ErrSignature):
		s.failed(w, r, http.StatusUnauthorized, map[string]string{"error": "bad signature"})
		return
	case errors.Is(err, webhook.ErrReplay):
		// A Mailgun token seen before. 406 tells Mailgun not to send it
		// again, and anyone else learns nothing more.
		s.reply(w, http.StatusNotAcceptable, map[string]string{"error": "signature used before"})
		return
	case errors.Is(err, webhook.ErrBusy):
		w.Header().Set("Retry-After", "60")
		s.reply(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
		return
	case errors.Is(err, webhook.ErrMalformed) && service == webhook.SendGrid:
		// SendGrid signed this body, so it really sent it, but it is not
		// an array of events. SendGrid retries anything but a 2xx for a
		// long time, and the same body would fail every time, so it is
		// logged and taken.
		if s.Log != nil {
			s.Log.Warn("a signed SendGrid post that is not an array of events was dropped", "service", service)
		}
		s.reply(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	case err != nil:
		s.reply(w, malformed, map[string]string{"error": "bad event"})
		return
	}
	if batch.Skipped > 0 && s.Log != nil {
		s.Log.Warn("provider events that are not valid events skipped", "service", service, "skipped", batch.Skipped)
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), RelayTime)
	defer cancel()
	settled := true
	for _, e := range batch.Events {
		if err := s.Events.HandleDeliveryEvent(ctx, e.ID, e.Event); err != nil {
			// The events before this one are recorded, and the relay
			// dedupes them when the provider sends the request again.
			settled = false
			if s.Log != nil {
				s.Log.Error("delivery event", "service", service, "kind", e.Event.Kind, "err", redact.Err(err))
			}
			break
		}
	}
	batch.Done(settled)
	if !settled {
		s.reply(w, http.StatusInternalServerError, map[string]string{"error": "try again"})
		return
	}
	s.reply(w, http.StatusOK, map[string]string{"status": "ok"})
}
