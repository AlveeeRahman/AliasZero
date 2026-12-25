package webhook

import (
	"strings"
	"testing"
)

// A Resend event about one transaction to several recipients does not say
// which one bounced, so it counts and stops no one.
func TestAResendEventWithSeveralRecipientsStopsNoOne(t *testing.T) {
	ev, err := Parse(fixture(t, "resend/bounced-two-recipients.json"))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != "bounced" || ev.Permanent || len(ev.To) != 2 {
		t.Fatalf("got %+v", ev)
	}
	if !strings.Contains(ev.Detail, "more than one recipient") {
		t.Fatalf("detail %q", ev.Detail)
	}
	// The same body with one recipient still stops it.
	one, err := Parse(fixture(t, "resend/bounced.json"))
	if err != nil || !one.Permanent {
		t.Fatalf("one recipient: %+v %v", one, err)
	}
}

// Only a bounce.type of Permanent stops the address. A type Resend does not
// document yet, or none, counts and does not stop.
func TestOnlyAPermanentResendBounceStops(t *testing.T) {
	body := string(fixture(t, "resend/bounced.json"))
	for typ, want := range map[string]bool{"Permanent": true, "permanent": true, "Temporary": false, "Transient": false, "Undetermined": false, "": false} {
		b := strings.Replace(body, `"type":"Permanent"`, `"type":"`+typ+`"`, 1)
		ev, err := Parse([]byte(b))
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind != "bounced" || ev.Permanent != want {
			t.Errorf("type %q: %+v", typ, ev)
		}
	}
	noBounce := strings.Replace(body, `"bounce":{`, `"other":{`, 1)
	if ev, err := Parse([]byte(noBounce)); err != nil || ev.Permanent {
		t.Errorf("no bounce object: %+v %v", ev, err)
	}
}
