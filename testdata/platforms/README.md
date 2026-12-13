# Website and shop notification mail

These files are contact form notifications as a website builder, shop or
form service would send them to `support@example.com`, with the
`Authentication-Results` header Cloudflare Email Routing puts on top when the
mail arrives. `scripts/platform_replay.py` posts each one to a running dev
server and checks what AliasZero does with it. `scripts/ci.sh` runs it.

All addresses are placeholders. `jane@customer.example` is the visitor who
filled in the form, `example.com` is the site.

AliasZero only cares about two things in these mails: is From an outside
address or our own domain, and who is in Reply-To. So each file tests one of
two paths, whatever platform name it carries.

- **From an outside sender** (Shopify's mailer, Wix, Squarespace, Webflow,
  Netlify): the normal path. The visitor in Reply-To becomes the customer.
- **From our own domain** (WordPress, a shop that sends from the support
  address, a store address on the site's domain): the site form path. The
  mail must also be authenticated for our domain, by Cloudflare's DMARC pass
  or an aligned DKIM signature, or it is dropped as a loop or a forgery.

## How sure each format is

| File | Path | Source for From and Reply-To |
|---|---|---|
| `shopify-mailer.eml` | outside | Shopify Community, "What is mailer@shopify.com" (2022): store name with `mailer@shopify.com`, answers go to the customer. Shopify changelog (June 2025): Shopify Forms reply-to is the customer. |
| `shopify-support.eml` | own domain | Shopify help, "Setting up your email": the store's sender email receives contact form messages. A store with its domain authenticated sends From that address. Exact headers not confirmed. |
| `netlify.eml` | outside | Netlify docs, form notifications: sent from `formresponses@netlify.com`, an `email` field sets Reply-To. |
| `webflow.eml` | outside | Webflow help, form submissions: sent from a branded address (`no-reply-forms@webflow.com`), Reply-To can be set from the form's email field. |
| `wix.eml` | outside | Wix help, "Dynamic reply-to": Reply-To is the visitor's email. The sender is not documented, so the file uses a placeholder (`forms@wix.example`). Sender **unverified**. |
| `squarespace.eml` | outside | **Unverified.** No primary source found for the sender or Reply-To. The file uses a placeholder sender. |
| `bigcommerce.eml` | own domain | **Unverified.** Assumes the store sends from an address on its own domain with the visitor in Reply-To. |
| `wordpress.eml` | own domain | WordPress core sends as `wordpress@` the site domain. Real CF7 mail was also tested against a live WordPress in `integrations/wordpress/tests/e2e.py`. |

An unverified row still tests the right AliasZero path for that header
shape. What it can't show is that the platform really sends that shape. A
real test store or site on each platform settles it.

## Forgeries

`spoof-*.eml` are mails From our own domain that must be dropped with nothing
sent: Cloudflare says DMARC fail, a forged DMARC pass placed below
Cloudflare's real fail, and no proof at all. The Go tests in
`internal/relay/sitemail_test.go` cover the DKIM cases (wrong key, another
domain, a look-alike domain, a changed Reply-To, a second From or Reply-To on
top).
