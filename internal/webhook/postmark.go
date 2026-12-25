package webhook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

// PostmarkMetadataKey is the metadata key AliasZero sends with each mail
// through Postmark, as the header X-PM-Metadata-aliaszero-msgid, holding the
// outward Message-ID without angle brackets. Postmark's own MessageID field
// is its internal id, not the mail's Message-ID.
const PostmarkMetadataKey = "aliaszero-msgid"

// postmarkTrace is the header Postmark sends with each webhook delivery. It
// stays the same across retries of one event.
const postmarkTrace = "X-PM-Webhook-Trace-Id"

// postmarkEvent is the part of a Postmark Bounce, SpamComplaint, Delivery
// or SubscriptionChange webhook the relay uses.
//
// Sources: https://postmarkapp.com/developer/webhooks/webhooks-overview,
// https://postmarkapp.com/developer/webhooks/bounce-webhook,
// https://postmarkapp.com/developer/webhooks/spam-complaint-webhook,
// https://postmarkapp.com/developer/webhooks/delivery-webhook and
// https://postmarkapp.com/developer/webhooks/subscription-change-webhook.
type postmarkEvent struct {
	RecordType  string         `json:"RecordType"`
	ID          json.Number    `json:"ID"`
	Type        string         `json:"Type"`
	Description string         `json:"Description"`
	Email       string         `json:"Email"`
	From        string         `json:"From"`
	Metadata    map[string]any `json:"Metadata"`
	Inactive    bool           `json:"Inactive"`
	// Recipient is a Delivery or SubscriptionChange field, the others are
	// SubscriptionChange fields.
	Recipient         string `json:"Recipient"`
	SuppressSending   bool   `json:"SuppressSending"`
	SuppressionReason string `json:"SuppressionReason"`
}

// What each Postmark bounce Type means for the relay. The types and their
// meaning are Postmark's list at
// https://postmarkapp.com/developer/api/bounce-api. Only a type that says
// the address itself is bad stops it: HardBounce (unknown user, mailbox not
// found) and BadEmailAddress (not a valid address). ManuallyDeactivated
// means Postmark will not send to it. A spam complaint is its own kind.
// Delays, soft bounces, blocks for content or reputation, DNS errors and
// DMARC refusals say nothing for good about the address, so they are only
// counted, unless Postmark set Inactive (see parsePostmark).
var postmarkTypes = map[string]struct {
	kind      string
	permanent bool
}{
	"HardBounce":              {relay.EventBounced, true},
	"BadEmailAddress":         {relay.EventBounced, true},
	"SpamComplaint":           {relay.EventComplained, true},
	"ManuallyDeactivated":     {relay.EventSuppressed, true},
	"Transient":               {relay.EventBounced, false},
	"SoftBounce":              {relay.EventBounced, false},
	"DnsError":                {relay.EventBounced, false},
	"Blocked":                 {relay.EventBounced, false},
	"SpamNotification":        {relay.EventBounced, false},
	"DMARCPolicy":             {relay.EventBounced, false},
	"Unknown":                 {relay.EventBounced, false},
	"Unconfirmed":             {relay.EventBounced, false},
	"SMTPApiError":            {relay.EventFailed, false},
	"TemplateRenderingFailed": {relay.EventFailed, false},
	// AutoResponder, Subscribe, Unsubscribe, AddressChange, OpenRelayTest,
	// VirusNotification, ChallengeVerification and InboundError are not
	// delivery failures of the relay's mail and are ignored.
}

// parsePostmark turns one Postmark webhook body into a DeliveryEvent.
// Postmark posts one event per request.
func parsePostmark(body []byte) (relay.DeliveryEvent, postmarkEvent, error) {
	var e postmarkEvent
	if err := json.Unmarshal(body, &e); err != nil {
		return relay.DeliveryEvent{}, e, ErrMalformed
	}
	ev := relay.DeliveryEvent{From: e.From, MessageID: postmarkMsgID(e.Metadata)}
	switch e.RecordType {
	case "Bounce":
		ev.To = recipients(e.Email)
		ev.Detail = detail(e.Type, e.Description)
		t := postmarkTypes[e.Type]
		ev.Kind, ev.Permanent = t.kind, t.permanent
		if e.Inactive && !ev.Permanent && e.Type != "InboundError" {
			// Postmark deactivated the address, for example after
			// repeated soft bounces, so it sends nothing more to it.
			ev.Kind, ev.Permanent = relay.EventSuppressed, true
		}
	case "SpamComplaint":
		ev.To = recipients(e.Email)
		ev.Kind, ev.Permanent = relay.EventComplained, true
	case "Delivery":
		ev.To = recipients(e.Recipient)
		ev.Kind = relay.EventDelivered
	case "SubscriptionChange":
		// SuppressSending true is a deactivation (a hard bounce, a spam
		// complaint or a manual suppression, unsubscribes included), false a
		// reactivation. The relay never turns an address back on by itself,
		// so a reactivation is ignored. This event names no From.
		if e.SuppressSending {
			ev.To = recipients(e.Recipient)
			ev.Kind, ev.Permanent = relay.EventSuppressed, true
			ev.Detail = detail(e.SuppressionReason)
		}
	}
	return ev, e, nil
}

// postmarkMsgID reads AliasZero's own Message-ID from the metadata.
func postmarkMsgID(md map[string]any) string {
	for k, v := range md {
		if s, ok := v.(string); ok && strings.EqualFold(k, PostmarkMetadataKey) {
			return msgID(s)
		}
	}
	return ""
}

// receivePostmark reads a Postmark event. Postmark does not sign webhooks
// ("Postmark does not currently support HMAC webhook signature
// verification", https://postmarkapp.com/developer/webhooks/webhooks-overview),
// so the Basic auth the server checked first is the only check.
//
// The event id is the X-PM-Webhook-Trace-Id header, which the same page says
// stays the same across retries. Without it, the id is Postmark's own ID and
// the RecordType (bounce and complaint IDs are separate counters), and for a
// record with no ID, such as a delivery or a subscription change, the
// SHA-256 of the body, which a retry repeats.
func receivePostmark(h http.Header, body []byte) (Batch, error) {
	ev, e, err := parsePostmark(body)
	if err != nil {
		return Batch{}, err
	}
	var id string
	if t := strings.TrimSpace(h.Get(postmarkTrace)); eventID(t) {
		id = "trace:" + t
	} else if _, err := strconv.ParseInt(string(e.ID), 10, 64); err == nil && eventID(e.RecordType) && len(e.RecordType) < 64 {
		id = e.RecordType + ":" + string(e.ID)
	} else {
		sum := sha256.Sum256(body)
		id = "body:" + hex.EncodeToString(sum[:])
	}
	return Batch{Events: []Event{{ID: Postmark + ":" + id, Event: ev}}}, nil
}
