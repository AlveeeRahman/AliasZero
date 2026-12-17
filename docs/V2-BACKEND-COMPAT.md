# AliasZero on every kind of website

Status: part of 2.0. Written 13 December 2026, updated 17 December 2026 with the ranking and plan below. Every usage figure and platform fact below has its source and the date it was read.

## The short answer

Websites fall into eight groups by how AliasZero plugs in. Five are covered with a client or plugin. Two, hosted shops and site builders, need no code and pass a replay of their notification mail. One, .NET and Java, has no client yet and works through the mail route. Each of the eight backends ranked in [Which backends come first](#which-backends-come-first) is covered and tested.

| Group | Examples | How AliasZero plugs in | Covered |
| --- | --- | --- | --- |
| 1. Hosted shops | Shopify, BigCommerce | Mail route: the shop's contact notification goes to the support address | Yes, no code. Replay passes |
| 2. Hosted site builders | Wix, Squarespace, Webflow | Mail route, or a small backend function with a client | Yes, no code for the mail route. Replay passes, live test still owed |
| 3. PHP CMS | WordPress, WooCommerce, Joomla, Drupal | WordPress plugin (own form and Contact Form 7), PHP client for the rest | Yes, built in this change |
| 4. Node CMS | Ghost, Strapi, Payload | Ghost has no built-in contact form. The JavaScript client in a small route | Yes, with the JavaScript client |
| 5. Web frameworks | Django, Flask, Laravel, Symfony, Rails, Express, Next.js, Go | A client and its ready contact handler | Yes: Python, PHP, Ruby, JavaScript, Go |
| 6. Static and JAMstack | Hugo, Jekyll, Astro, Eleventy on Netlify, Cloudflare Pages, GitHub Pages | The host's form service on the mail route, or a serverless function | Yes |
| 7. Serverless and edge | Cloudflare Workers, Vercel and Netlify functions, AWS Lambda | JavaScript or Python client in the function | Yes, with one network rule (below) |
| 8. .NET and Java | ASP.NET, Spring | No client yet. The mail route works | Gap: no client |

AliasZero only ever needs two things from a site's domain: its mail goes through Cloudflare Email Routing, and its backend (if it has one) can reach AliasZero's `POST /inbound`. Everything else is about where the contact form lives.

## Two ways in

**The mail route.** Many platforms already email each form submission to an address the owner picks, with the visitor in Reply-To. Set that address to the support address, for example `support@example.com`. AliasZero treats it like mail from the visitor: the owner gets it with a reply address, and the answer goes back to the visitor from the support address. No code, nothing to install. This covers groups 1, 2 and 6, and any CMS form plugin that emails.

Before this change, AliasZero dropped such a mail as a loop when the platform wrote it From an address on the site's own domain, such as WordPress's `wordpress@example.com`. It now forwards it when three things hold. Reply-To names an outside visitor. The mail carries none of the relay's own headers and comes from no reply address and no owner mailbox. And the mail proves it was sent for the site's domain: Cloudflare's own Authentication-Results header says DMARC pass, or a valid DKIM signature aligned with the domain signs From. Anything else From the site's own domain is dropped as a loop or a forgery. A shop may send from the support address itself, as long as it is authenticated, because the relay never sends a support address with an outside Reply-To.

**The signed call.** A site with its own backend posts the form to that backend, and the backend sends it to AliasZero with a client. The client checks the input with the same rules as every other client, signs the call with `ALIASZERO_SECRET` and gets a clear answer: forwarded, a field error, or refused. This is better than the mail route when the site has a backend, because bad input is caught before anything is sent and the visitor sees the result.

## One layer for every backend

Every backend in this plan talks to the same thing: one AliasZero instance (`aliaszero serve`) on a Linux server the owner controls. That can be a VPS, a home server, or the same server that already runs the WordPress, Laravel, Django, Rails or Node site. The site reaches it in one of the two ways above, and nothing about how mail leaves depends on the backend.

Hosted platforms (Shopify, BigCommerce, Wix, Squarespace, Webflow) can't run a server of their own. A shop owner runs AliasZero on one small server elsewhere and points the platform's contact notification at the support address, which is the mail route. Mail going out then works exactly as it does for any other owner.

**How mail leaves.** `ALIASZERO_SEND=auto` is the default, and `pickSend` in `cmd/aliaszero/outgoing.go` decides once at start:

1. With only an SMTP relay set up, the relay sends. For Resend that is `smtp.resend.com` with an API key that has sending access, the installer's default.
2. With only a DKIM key (`aliaszero dkim-key`), AliasZero delivers mail itself on port 25.
3. With both, it delivers itself when port 25 answers and uses the relay when it doesn't. Most cloud hosts block port 25, so the relay is the usual result there. `TestAutoFallsBackToTheRelayWhenPort25IsBlocked` covers this.

`ALIASZERO_SEND=relay` or `direct` pins one choice. The [Sending mail](../docs-src/sending.md) guide has the setup for each, including an exit server over WireGuard where a host blocks port 25.

**Between two AliasZero owners.** When the receiving domain runs AliasZero too, its DNS says so, and the sending instance switches by itself to Line over UDP port 7443 with internal encryption A (trust through DNS keys) and B (the sealed envelope). Anyone else gets the normal path above. See [V2-LINE.md](V2-LINE.md) and [V2-OWNER-PIPE.md](V2-OWNER-PIPE.md).

## The groups

### 1. Hosted shops: Shopify, BigCommerce

- **Share.** Shopify runs 5.6% of all websites (8.5% of sites with a known CMS), per W3Techs on 13 December 2026. [W3Techs CMS survey](https://w3techs.com/technologies/overview/content_management)
- **Code the owner can run.** None on the server. Shopify apps run on the app maker's own host, and an app proxy can pass storefront requests to it, signed by Shopify (Shopify's app proxy docs, read 13 December 2026).
- **Route.** Mail route. Shopify sends contact form submissions to the store's sender email ([Shopify email settings help](https://help.shopify.com/en/manual/intro-to-shopify/initial-setup/setup-your-email), read 11 December 2026). Set the sender email to the support address. A 2022 Shopify Community answer shows the notification coming From `mailer@shopify.com` with the visitor in Reply-To ([thread](https://community.shopify.com/t/what-is-mailer-shopify-com/118519)). Shopify Forms set Reply-To to the customer since June 2025 ([Shopify changelog](https://changelog.shopify.com/posts/reply-directly-to-customers-who-submit-a-shopify-form)). BigCommerce sends its contact form to the "Email Questions to" address.
- **What to watch.** Shopify's own order mail keeps going out from Shopify, signed with the CNAME records Shopify gives. The domain keeps one SPF record that names both senders, and one DMARC record. Moving the MX records to Cloudflare turns off any mail forwarding Shopify or the registrar did before.
- **Tested.** The replay with Shopify's sourced headers passes, and no live store test is planned. If Shopify writes the notification From the support address itself, AliasZero forwards it when the store's domain is authenticated in Shopify (DKIM aligned or DMARC pass). An unauthenticated copy is dropped. A Shopify app (app proxy to a small server with the JavaScript client) only matters if a shop wants a form with field checks. Not built.
- **Effort and risk.** Setup only. Low risk: nothing runs on the shop.

### 2. Hosted site builders: Wix, Squarespace, Webflow

- **Share.** Wix 4.1%, Squarespace 2.4%, Webflow 0.8% of all websites, W3Techs, 13 December 2026.
- **Code the owner can run.** Wix runs backend code (Velo) and can call outside services with `wix-fetch` (Wix's Velo docs, read 7 December 2026). Squarespace runs none, and its forms store to email, Google Drive or Mailchimp with no webhook ([Squarespace form storage](https://support.squarespace.com/hc/articles/205814638), updated 13 October 2026). Webflow sends form notifications from a branded address, `no-reply-forms@webflow.com`, can set Reply-To from the form's email field, and can post to a custom action URL ([Webflow form submissions](https://help.webflow.com/hc/en-us/articles/33961344521235), read 13 December 2026). Wix can set Reply-To to the visitor's email ([Wix dynamic reply-to](https://support.wix.com/en/article/dynamic-reply-to-address), stored copy of 20 October 2026). The sender address Wix and Squarespace use is not documented in what I could read.
- **Route.** Mail route for all three. Wix can also use a Velo backend function with the same signing code as the JavaScript client.
- **Missing.** A live test of each builder's notification headers, Squarespace's above all, since no source shows it puts the visitor in Reply-To. A Wix Velo snippet.
- **Effort and risk.** Setup only. Low risk.

### 3. PHP CMS: WordPress, WooCommerce, Joomla, Drupal

- **Share.** WordPress runs 37.6% of all websites (57.2% of known CMS sites). Joomla 1.0%, Drupal 0.6%. PHP is the server language of 67.3% of sites. W3Techs, 16 and 17 December 2026. [W3Techs languages](https://w3techs.com/technologies/overview/programming_language)
- **Code the owner can run.** Plugins and modules in PHP.
- **Route.** The AliasZero Contact plugin, [integrations/wordpress](../integrations/wordpress): a `[aliaszero_contact]` form, and a Contact Form 7 switch that sends every Contact Form 7 form through AliasZero and falls back to Contact Form 7's own mail if AliasZero can't be reached. Contact Form 7 lets a plugin skip its mail with the `wpcf7_skip_mail` filter ([Contact Form 7 source](https://github.com/rocklobster-in/contact-form-7/blob/master/includes/submission.php)). Joomla and Drupal sites use the PHP client in a small module, or the mail route.
- **Built in this change.** The PHP client (`clients/php`, PHP 8.1+, no dependencies), the WordPress plugin, and a build script for the plugin zip. Nothing is published to wordpress.org.
- **Missing.** WPForms, Gravity Forms and WooCommerce-specific forms still use the mail route. A Drupal module.
- **Effort and risk.** Install a plugin and set a secret. Medium risk: WordPress sites are attacked often, so the plugin keeps the secret in `wp-config.php`, checks a nonce, has a honeypot and a rate limit.

### 4. Node CMS: Ghost, Strapi, Payload

- **Code the owner can run.** Ghost has no built-in contact form, per Ghost staff on the Ghost forum in February 2025. Strapi and Payload are Node apps the owner runs.
- **Route.** The JavaScript client in a small route next to the CMS, or the mail route through a form service.
- **Missing.** A Ghost walkthrough.
- **Effort and risk.** A small route. Low risk.

### 5. Web frameworks

| Framework | Client | Ready handler |
| --- | --- | --- |
| Django, Flask | `clients/python` | Django app and form |
| Laravel, Symfony, plain PHP | `clients/php` (built in this change) | Laravel controller and service provider, `ContactEndpoint::serve()` for plain PHP |
| Rails, Sinatra, Rack | `clients/ruby` (built in this change) | `AliasZero::ContactApp`, a Rack app |
| Express, Next.js, node:http | `clients/js` | `createContactHandler`, `createNodeContactHandler` |
| Go | `clients/go` | `ContactHandler` |

All five answer the browser with the same JSON, so one front end fits any of them. All five pass the shared signature vector in `internal/server/testdata/signature.json` and the same start address cases as the Go client. Server-side share for context: PHP 67.3%, JavaScript 9.6%, Ruby 7.5%, Python 1.3%, Go under 0.1% of sites (W3Techs, 12 December 2026). Usage share is not the same as how many owners would pick AliasZero, so the order here is by what exists. The ranking below uses both measures.

- **Effort and risk.** One route and one secret. Low risk when the backend is on the same host.

### 6. Static and JAMstack

- **Code the owner can run.** None at request time, unless the host adds functions.
- **Route.** Netlify Forms emails each submission from `formresponses@netlify.com` with Reply-To taken from a field named `email` ([Netlify form notifications](https://docs.netlify.com/manage/forms/notifications/), stored copy of 12 December 2026), so the mail route works. Since November 2026 the recipient must be a member of the Netlify team, or confirm a one-time email that Netlify is still rolling out to teams. That confirmation mail reaches the owner through AliasZero like any other mail. Where confirmation isn't available yet, the owner's own Netlify account email has to be the recipient, and the mail route doesn't fit. Sites without a form service use a serverless function (group 7).
- **Effort and risk.** Setup only. Low risk.

### 7. Serverless and edge

- **Route.** The JavaScript client is built for Node 20.3 or newer, Bun, Deno and edge runtimes such as Cloudflare Workers and Vercel or Netlify functions. The Python client uses only the standard library, so it fits a Python function such as AWS Lambda, though that has not been tested.
- **The network rule.** A function on another host can't reach `127.0.0.1`. It must call AliasZero's public inbound route, which only accepts traffic through Cloudflare. Cloudflare's Bot Fight Mode can block such server-to-server calls, so the site's owner adds a WAF skip rule for that one path.
- **Effort and risk.** A function and a WAF rule. Medium risk: the secret lives in the function's settings, and the call crosses the internet, so it must be HTTPS.

### 8. .NET and Java

- **Share.** ASP.NET 4.1%, Java 5.5% of sites (W3Techs, 12 December 2026).
- **Route today.** The mail route.
- **Missing.** A C# and a Java client. My estimate is that each would be about the size of the Ruby client: signature, contact rules, message builder, one handler. Not built in this change.

## Which backends come first

This ranks eight backends by how many site makers would use AliasZero through each. There is no single count for that, so the ranking uses two measures that can't be added together:

- **Sites:** share of all websites, from W3Techs ([CMS](https://w3techs.com/technologies/overview/content_management), 16 December 2026, [server-side languages](https://w3techs.com/technologies/overview/programming_language), 17 December 2026).
- **Developers:** share of the 10,281 people who answered the web frameworks question in the [Stack Overflow Developer Survey 2026](https://survey.stackoverflow.co/2026/technology/data) and did extensive work with that framework in the past year.

| Rank | Backend | Sites | Developers | Way in | Tested for real |
| --- | --- | --- | --- | --- | --- |
| 1 | WordPress | 37.6% of all websites, 57.2% of known CMS | 13.3% | AliasZero Contact plugin | Yes, WordPress 7.2 with Contact Form 7 6.2.6 |
| 2 | Node.js and Express | JavaScript is the server language of 9.6% of sites | Node.js 46.4%, Express 15.6% | `clients/js`, `createNodeContactHandler` | Yes, node:http and Express |
| 3 | Next.js and React | in the 9.6% above | React 41.5%, Next.js 20.6% | `clients/js`, `createContactHandler` in a route handler | Yes, Next.js 16.5.3 with `next build` and `next start` |
| 4 | Shopify | 5.6% of all websites, 8.5% of known CMS | not asked | Mail route, no code | Replay passes |
| 5 | Django, and Python in general | Python is the server language of 1.3% of sites | Django 11.3%, FastAPI 18.5%, Flask 12.5% | `clients/python`, Django app | Yes, Django 5.2 with CSRF on |
| 6 | Laravel and plain PHP | PHP is the server language of 67.3% of sites, most of it WordPress | Laravel 7.6% | `clients/php`, Laravel controller, `ContactEndpoint` | Yes, plain PHP, and a new Laravel app with its CSRF cookie flow and route rate limit |
| 7 | Static sites | static files serve 2.1% of sites | Astro 6.2% | Host form service on the mail route, or a function with `clients/js` | The Netlify Function, under Netlify CLI and as its deploy bundle. Netlify Forms by replay |
| 8 | Rails | Ruby is the server language of 7.5% of sites | Ruby on Rails 5.7% | `clients/ruby`, `AliasZero::ContactApp` | Yes, the Rack app on Rack 3.2, and mounted in a new Rails 8.1 app on Puma with rack-attack |

WordPress leads by sites, and Node.js leads among developers. Shopify is placed by its share of sites, since the survey doesn't ask about it. The rest follow the developer share, because the server language share can't be split by framework.

### Site mail through the support address

A site's own notification mail can reach the support address safely on every backend, under one rule in `internal/relay/relay.go`. Mail From an outside sender with the visitor in Reply-To, such as Shopify's or Netlify's notification, is forwarded like any customer mail. Mail From the site's own domain is forwarded only when Cloudflare's Authentication-Results header says DMARC pass, or a valid DKIM signature aligned with the domain signs it, and Reply-To names an outside visitor. Anything else From the domain is dropped as a loop or a forgery. `internal/relay/sitemail_test.go` covers both, and the live stack run showed WordPress's unsigned `wp_mail` being dropped with nothing sent.

So a framework site that sends its own form mail From its domain needs that mail signed by its sender. The signed call through a client needs no mail signing at all, which is why it is the first choice wherever the site has a backend.

### The plan for each

1. **WordPress.** The owner uploads the plugin zip, puts `ALIASZERO_SECRET` in `wp-config.php`, sets the endpoint and support address, and turns on the Contact Form 7, WPForms or Gravity Forms switch if the site uses one. All three let a plugin skip their own mail, so each has its own switch, off by default. WPForms and Gravity Forms keep sending a confirmation to the visitor, and every form plugin sends its own mail when AliasZero is down. Publishing to wordpress.org is a separate decision.
2. **Node.js and Express.** The owner runs `npm install @aliaszero/client`, sets `ALIASZERO_ENDPOINT`, `ALIASZERO_SECRET` and `ALIASZERO_SUPPORT_ADDRESS`, and mounts the handler on one route. Nothing is missing for the handler itself.
3. **Next.js and React.** The owner adds `app/api/contact/route.ts` with `createContactHandler` (see `examples/nextjs`), and the React form posts to it through the browser entry, which holds no secret. The route makes the client on the first request, so `next build` runs without the secret. Next.js 16 builds with Turbopack, which resolves nothing outside the app's root, so the owner installs the client from npm (`npm install @aliaszero/client`) or from the `npm pack` tarball. The example in this repo installs it by path and sets `turbopack.root` in `next.config.ts` for that alone.
4. **Shopify.** The owner sets the store's sender email to the support address, keeps Shopify's DKIM records, and keeps one SPF and one DMARC record for the domain. The replay in `testdata/platforms` passes with Shopify's sourced headers. A Shopify app comes only if shops ask for a form with field checks.
5. **Django and Python.** The owner adds the Django app's URLs and keeps CSRF on. FastAPI and Flask, each of which has more developers than Django in the survey, get ready handlers too: `aliaszero.fastapi.contact_router` and `aliaszero.flask.contact_blueprint`.
6. **Laravel and plain PHP.** The owner installs `clients/php`, adds the route in `routes/web.php` with a rate limit, and keeps Laravel's CSRF check on. A full Laravel app ran in the live stack with the route, its middleware, CSRF and the rate limit (`docs/LIVE-STACK.md`).
7. **Static sites.** The owner points the host's form notifications at the support address, or adds a function with `clients/js` and a WAF skip rule for AliasZero's inbound path. `examples/netlify` is that function for Netlify, with a per-visitor rate limit in its config. Netlify Forms notifications are covered by replay. A short Astro example comes only if owners ask for one.
8. **Rails.** The owner mounts `AliasZero::ContactApp` in `config/routes.rb`, with `rack-attack` or a similar rate limit and a captcha, because a mounted Rack app skips Rails' CSRF check. A new Rails 8.1 app on Puma ran it in the live stack, and `clients/ruby/README.md` has the rack-attack setup it needed.

## Points the first ask missed

- **Hosted platforms send their own mail.** Order confirmations, password resets and shipping mail keep going out from Shopify, Wix or Squarespace. AliasZero only handles mail to the support address. The domain needs one SPF record naming every sender and one DMARC record.
- **Cloudflare Email Routing needs Cloudflare's nameservers**, replaces the domain's MX records, and adds `include:_spf.mx.cloudflare.net` to SPF ([Cloudflare Email Routing docs](https://developers.cloudflare.com/email-routing/), read 12 December 2026). Any mailbox that lived on the old MX records has to move first.
- **Spoofed own-domain mail.** The mail route fix only forwards mail From the site's own domain when it is authenticated for that domain. A forgery is dropped, and the tests cover a missing signature, a wrong key, another or look-alike domain, a forged DMARC pass below Cloudflare's fail, a Reply-To changed after signing, and a second From or Reply-To added on top. Spoofed mail sent straight to a reply address is refused because only the owner may answer there. One limit stays: if a platform's signature doesn't cover Reply-To, someone who already holds a signed copy of that site's notification could change Reply-To and send it again. That copy only ever goes to the support address, so this needs the mail itself first.
- **Every public form needs a captcha and a rate limit.** Anyone can type anyone's address into a form. The WordPress plugin and the Laravel example rate-limit. The Rails app needs `rack-attack` or similar.
- **The secret never goes into a page**, a theme file, or a builder's front-end code. Builders without server code use the mail route for this reason.

## What is still open

- Live tests of the mail route with real BigCommerce, Wix, Squarespace, Webflow and Netlify forms. Shopify is covered by its replay, and no live store test is planned. The replays in `testdata/platforms` use sourced headers for Shopify, Netlify and Webflow. The Wix sender, and Squarespace's and BigCommerce's headers, are not confirmed by a source.
- C# and Java clients.
- A Shopify app, a Wix Velo snippet and a Drupal module, only if owners ask for them.

## How this change was tested

`scripts/ci.sh` runs every client against `cmd/aliaszero-devserver`, the real server code with a fake mail sender. New in this change: `scripts/platform_replay.py` posts each notification in `testdata/platforms` to the dev server, checks the forward reaches only the owner with the visitor as customer, has the owner answer, and checks the answer reaches the visitor from the support address. It also checks that three forgeries are dropped with nothing sent. `internal/relay/sitemail_test.go` covers the DKIM and loop cases. Also new: the PHP client's unit and end to end checks, the Laravel controller on real Illuminate 12 packages from a lock file, a parse check of every WordPress plugin file and a check that the plugin zip loads its bundled client, and the Ruby client's minitest run. The WordPress plugin was also run on a real WordPress 7.2 site with Contact Form 7 6.2.6 using `integrations/wordpress/tests/e2e.py`, including the fallback to Contact Form 7's own mail when AliasZero is down.

A second, fully real round ran on December 16, 2026 with `scripts/live_stack.py` (see `docs/LIVE-STACK.md`). AliasZero was the real `aliaszero serve` with its own database, and every mail went over STARTTLS to a local Mailpit. WordPress 7.2 with the plugin and Contact Form 7 6.2.6 passed all 21 checks, twice in a row. The ready handlers passed every check on real servers: the Node `node:http` and Express examples, the Go `contactform` example, the plain PHP `ContactEndpoint`, the Laravel controller on Illuminate 12.77, the Django 5.2 example with CSRF on, and the Ruby `ContactApp` on Rack 3.2 with WEBrick. Shopify was left out of this round.

A third round ran on December 17, 2026, the same way. WordPress with WPForms Lite 1.9.8.4 passed the new `live_stack.py wpforms` check: with the switch on, the owner got only the AliasZero forward and the visitor still got WPForms' confirmation, and with the switch off or AliasZero down WPForms sent both of its own notifications. The WPForms copy came from a GitHub mirror of the wordpress.org release, because wordpress.org was out of reach from the test machine. Gravity Forms is a paid plugin and was tested only with the fakes in `integrations/wordpress/tests/hooks.php`, which also cover WPForms and Contact Form 7 and run in `scripts/ci.sh`. The Contact Form 7 checks passed again with the WPForms switch on. A Next.js 16.5.3 app with the route from `examples/nextjs`, built with `next build` and run with `next start`, passed every `live_stack.py endpoint` check, with the client installed from the `npm pack` tarball and again by path from the example folder. The Netlify Function in `examples/netlify` passed the same checks under `netlify functions:serve` from Netlify CLI 27.29, and again as the deploy bundle `netlify functions:build` made, served on `node:http`.
