# Webhook test fixtures

Each file is a provider's published sample payload, trimmed to the fields AliasZero reads plus a few neighbours, with placeholder addresses (`support@example.com`, `jane@customer.example` and the like) in place of the samples' own. Where a provider page shows no sample for a case, the file is made in the same shape as that provider's sample and says so below. The tests sign these bodies with keys they make at run time, so no key sits in the repository.

## Resend

From the per-event pages linked from https://resend.com/docs/dashboard/webhooks/event-types.md, such as https://resend.com/docs/webhooks/emails/bounced, https://resend.com/docs/webhooks/emails/suppressed and https://resend.com/docs/webhooks/emails/failed. `message_id` is described at https://resend.com/changelog/message-id-for-sent-emails.

| File | Source |
| --- | --- |
| `resend/bounced.json` | Bounced sample. |
| `resend/bounced-temporary.json` | Made in the bounced shape with `bounce.type` `Temporary`, a value the bounced page lists. |
| `resend/bounced-two-recipients.json` | The bounced sample with a second address in `to`, as a reply with Cc that went out in one transaction. |
| `resend/complained.json` | Complained sample. |
| `resend/suppressed.json` | Suppressed sample. |
| `resend/delivery_delayed.json` | Delivery delayed sample. |
| `resend/failed.json` | Failed sample. |
| `resend/delivered.json` | Delivered sample. |
| `resend/opened.json` | Opened sample, an event type AliasZero ignores. |

## Postmark

| File | Source |
| --- | --- |
| `postmark/bounce-hard.json` | https://postmarkapp.com/developer/webhooks/bounce-webhook sample. |
| `postmark/bounce-soft.json` | Made in the bounce shape with `Type` `SoftBounce`, from https://postmarkapp.com/developer/api/bounce-api. |
| `postmark/spam-complaint.json` | https://postmarkapp.com/developer/webhooks/spam-complaint-webhook sample. |
| `postmark/subscription-change.json` | https://postmarkapp.com/developer/webhooks/subscription-change-webhook sample. |
| `postmark/delivery.json` | https://postmarkapp.com/developer/webhooks/delivery-webhook sample. AliasZero only counts it. |

The `Metadata` of each file holds `aliaszero-msgid`, the key AliasZero sends with `X-PM-Metadata-aliaszero-msgid`.

## Mailgun

The `event-data` part of the samples at https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/webhook-payloads. The tests wrap each in `{"signature": ..., "event-data": ...}` as https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/securing-webhooks describes.

| File | Source |
| --- | --- |
| `mailgun/failed-permanent.json` | Permanent failure sample. |
| `mailgun/failed-temporary.json` | Temporary failure sample. |
| `mailgun/failed-suppressed.json` | Made in the permanent failure shape with `reason` `suppress-bounce`, a send to an address already on the bounce list. |
| `mailgun/complained.json` | Complained sample. |
| `mailgun/delivered.json` | Delivered sample. |
| `mailgun/opened.json` | Made in the same shape with `event` `opened`, an event type AliasZero ignores. |

## SendGrid

`sendgrid/batch.json` is one Event Webhook post, an array. Its bounce, blocked, dropped (Bounced Address), deferred, delivered, spamreport and open elements are the samples at https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/event. The dropped element with reason `Expired` uses a reason from that page's list. The `aliaszero_msgid` fields are the unique argument AliasZero sends in `X-SMTPAPI`, which SendGrid returns as a top-level field. The last two elements are broken on purpose: one has a number for `sg_event_id` and one has no `sg_event_id`.
