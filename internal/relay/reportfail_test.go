package relay

import (
	"context"
	"fmt"
	"net/textproto"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/redact"
)

// The owner's own provider refuses the note that passes on a delivery
// report, with the report and without it. That report is the only sign
// that a reply to the customer bounced, so aliaszero failures lists it as
// a report of its own kind with the conversation, never with an address
// other than the owner's.
func TestARefusedReportNoteIsListedWithItsConversation(t *testing.T) {
	f := serviceFixture(t, false)
	ctx := context.Background()
	token := f.forward(t)
	out := f.ownerTo(t, token)
	refuse := fmt.Errorf("smtp data: %w", &textproto.Error{Code: 550, Msg: "5.7.1 provider refuses notes about jane@customer.example"})
	f.relay.send = &refuseIf{text: "", err: refuse, next: f.sender}
	report := dsnWith("a", "jane@customer.example", "", serviceID, "failed", "5.1.1")
	if _, err := f.relay.Handle(ctx, "", out[0].from, report); err != nil {
		t.Fatal(err)
	}
	list, err := f.relay.store.ListFailures(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range list {
		got = append(got, x.Kind+" "+x.Reason)
		if strings.Contains(x.Reason, "jane@customer.example") {
			t.Fatalf("a failure names the customer: %q", x.Reason)
		}
	}
	if len(list) != 1 || list[0].Kind != FailedReport || list[0].Rcpt != "owner@gmail.example" ||
		!strings.Contains(list[0].Reason, "delivery report for conversation "+redact.Token(token)+" was not delivered to you") ||
		!strings.Contains(list[0].Reason, "550 5.7.1") {
		t.Fatalf("failures %q", got)
	}
}
