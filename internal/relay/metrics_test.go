package relay

import (
	"bytes"
	"context"
	"errors"
	"net/textproto"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

func TestFailedForwardIsListedMasked(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.sender.err = &textproto.Error{Code: 550, Msg: "5.1.1 owner@mail.example: mailbox unavailable"}
	if _, err := handleMail(t, f, customerMail); err == nil {
		t.Fatal("a refused forward went through")
	}
	f.sender.err = errors.New("dial tcp: connection refused")
	_, _ = handleMail(t, f, strings.Replace(customerMail, "<c1@", "<c2@", 1))

	list, err := f.relay.store.ListFailures(ctx, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("failures %d %v", len(list), err)
	}
	for _, fl := range list {
		if fl.Kind != FailedForward || fl.Rcpt != f.relay.cfg.ForwardTo {
			t.Fatalf("failure %+v", fl)
		}
		if strings.Contains(fl.Reason, "owner@mail.example") {
			t.Fatalf("reason names an address: %q", fl.Reason)
		}
	}
	var reasons []string
	for _, fl := range list {
		reasons = append(reasons, fl.Reason)
	}
	all := strings.Join(reasons, " | ")
	if !strings.Contains(all, "550 5.1.1") || !strings.Contains(all, "not sent: ") {
		t.Fatalf("reasons %q", all)
	}
	if f.count(t, eventSendFailed) != 2 {
		t.Fatal("not counted")
	}
}

func TestMetricsShowCountsOnly(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.DMARCPolicy = DMARCHold
	ctx := context.Background()
	if _, err := handleMail(t, f, customerMail); err != nil {
		t.Fatal(err)
	}
	if _, err := handleMail(t, f, dmarcFail+strings.Replace(customerMail, "<c1@", "<c2@", 1)); err != nil {
		t.Fatal(err)
	}
	if err := f.relay.store.Suppress(ctx, "gone@customer.example", store.SuppressBounced); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := f.relay.WriteMetrics(ctx, &b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`aliaszero_events_last_24h{kind="sent"} 1`,
		`aliaszero_events_last_24h{kind="dmarc-held"} 1`,
		`aliaszero_events_last_24h{kind="dmarc-note"} 1`,
		`aliaszero_events_last_24h{kind="send-failed"} 0`,
		`aliaszero_events_last_24h{kind="spam-labelled"} 0`,
		"aliaszero_held_mail 1",
		`aliaszero_stopped_addresses{reason="bounced"} 1`,
		"# TYPE aliaszero_events_last_24h gauge",
		"aliaszero_up 1",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "@") || strings.Contains(out, `kind="inbound"`) {
		t.Fatalf("metrics carry an address or the per-customer counter:\n%s", out)
	}
}
