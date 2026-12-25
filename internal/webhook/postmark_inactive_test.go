package webhook

import (
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// Postmark sets Inactive when it deactivated the address and sends nothing
// more to it. That stops the address in AliasZero too, whatever the bounce
// Type, also a Type the table otherwise ignores or only counts. Only an
// InboundError, which is about mail coming in, stays ignored.
func TestAnInactivePostmarkBounceStopsTheAddress(t *testing.T) {
	body := string(fixture(t, "postmark/bounce-soft.json"))
	if !strings.Contains(body, `"Type":"SoftBounce"`) || !strings.Contains(body, `"Inactive":false`) {
		t.Fatalf("fixture changed: %s", body)
	}
	for _, c := range []struct {
		typ      string
		inactive bool
		kind     string
		stops    bool
	}{
		{"SoftBounce", false, relay.EventBounced, false},
		{"SoftBounce", true, relay.EventSuppressed, true},
		{"AutoResponder", false, "", false},
		{"AutoResponder", true, relay.EventSuppressed, true},
		{"VirusNotification", true, relay.EventSuppressed, true},
		{"InboundError", true, "", false},
		{"HardBounce", true, relay.EventBounced, true},
	} {
		b := strings.Replace(body, `"Type":"SoftBounce"`, `"Type":"`+c.typ+`"`, 1)
		if c.inactive {
			b = strings.Replace(b, `"Inactive":false`, `"Inactive":true`, 1)
		}
		ev, _, err := parsePostmark([]byte(b))
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind != c.kind || ev.Permanent != c.stops {
			t.Errorf("%s inactive %v: got %q permanent %v", c.typ, c.inactive, ev.Kind, ev.Permanent)
		}
	}
}
