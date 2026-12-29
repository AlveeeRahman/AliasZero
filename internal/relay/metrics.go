package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
)

// eventSendFailed counts sends the mail provider did not take.
const eventSendFailed = "send-failed"

// Kinds of failed send in the list aliaszero failures shows.
const (
	FailedForward = "forward"
	FailedReply   = "reply"
	FailedStart   = "start"
	FailedNote    = "note"
	// FailedReport is the note that passes a delivery report on to the
	// owner, about a reply or start that bounced. Its row names the
	// conversation, since the report was the owner's only sign of it.
	FailedReport = "report"
)

// failed records a send the mail provider did not take, so the owner can
// see it later with aliaszero failures and in /metrics. The provider's
// answer is kept with addresses masked.
func (r *Relay) failed(ctx context.Context, kind, rcpt string, err error) {
	r.failedWith(ctx, kind, rcpt, "", err)
}

// failedWith is failed with words that go before the provider's answer.
// what must not hold an address.
func (r *Relay) failedWith(ctx context.Context, kind, rcpt, what string, err error) {
	r.sent(ctx, eventSendFailed)
	reason := failureReason(err)
	if what != "" {
		reason = what + ": " + reason
	}
	if err := r.store.AddFailure(ctx, kind, rcpt, reason); err != nil {
		r.log.Error("record failed send", "err", redact.Err(err))
	}
}

// failureReason is the provider's answer to a failed send with addresses
// masked, at most 300 bytes.
func failureReason(err error) string {
	var reason string
	var te *textproto.Error
	if errors.As(err, &te) {
		reason = fmt.Sprintf("%d %s", te.Code, redact.Text(te.Msg))
	} else {
		reason = "not sent: " + redact.Err(err)
	}
	if len(reason) > 300 {
		reason = reason[:300]
		for !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
	}
	return reason
}

// metricKinds always show in /metrics, at zero when nothing happened, so
// a dashboard sees every series from the start.
var metricKinds = []string{
	eventSent, eventOwnerSent, eventSendFailed, eventConfirmNote, eventBounceNote, eventLimitNote,
	"spam-labelled", "spam-refused", eventSpamFailed, "spam-list-refused",
	eventDMARCHeld, eventDMARCRefused, eventDMARCNote, eventReleaseReply,
	eventAliasDisabled, eventAliasPaused, eventBlocked,
	"delivery-" + EventBounced, "delivery-" + EventComplained,
}

var metricLabel = regexp.MustCompile(`^[a-z0-9_.-]{1,40}$`)

// WriteMetrics writes counts in the Prometheus text format. It carries
// counts only, never an address or a subject.
func (r *Relay) WriteMetrics(ctx context.Context, w io.Writer) error {
	ev, err := r.store.EventCounts(ctx, r.now().Add(-24*time.Hour))
	if err != nil {
		return err
	}
	for _, k := range metricKinds {
		if _, ok := ev[k]; !ok {
			ev[k] = 0
		}
	}
	// Rate counters count the same mail as sent.
	delete(ev, eventInbound)
	delete(ev, eventDomain)
	delete(ev, eventDMARCFail)
	held, err := r.store.QuarantineCounts(ctx)
	if err != nil {
		return err
	}
	stopped, err := r.store.SuppressedCounts(ctx)
	if err != nil {
		return err
	}
	gauge := func(name, help, label string, m map[string]int) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		keys := make([]string, 0, len(m))
		for k := range m {
			if metricLabel.MatchString(k) {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		if label == "" {
			n := 0
			for _, v := range m {
				n += v
			}
			fmt.Fprintf(w, "%s %d\n", name, n)
			return
		}
		for _, k := range keys {
			fmt.Fprintf(w, "%s{%s=%q} %d\n", name, label, k, m[k])
		}
	}
	gauge("aliaszero_events_last_24h", "What the relay did in the last 24 hours, by kind.", "kind", ev)
	gauge("aliaszero_held_mail", "Mail held for the owner to release or drop.", "", held)
	gauge("aliaszero_stopped_addresses", "Customer addresses that get no more mail, by reason.", "reason", stopped)
	if n, b, _, err := r.store.SafeTotals(ctx); err == nil {
		gauge("aliaszero_safe_copies", "Sealed safe copies of mail that was not delivered.", "", map[string]int{"": n})
		gauge("aliaszero_safe_copy_bytes", "Bytes the safe copies take on this server.", "", map[string]int{"": int(b)})
	}
	_, err = fmt.Fprintf(w, "# HELP aliaszero_up The relay answered.\n# TYPE aliaszero_up gauge\naliaszero_up 1\n")
	return err
}
