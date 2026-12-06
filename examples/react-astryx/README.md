# Contact form on Astryx

The one web page AliasZero has: the form customers use to write to support. It is built on Meta's Astryx design system (MIT), started from the Astryx `contact-form` template, and posts to your own backend, which signs the message for AliasZero. No secret reaches the browser.

What follows Astryx's own rules, checked by `npx astryx doctor --built .` in local CI:

- Every element is an Astryx component, with no raw `div`, hand-drawn icons, raw colours or custom styling.
- The theme comes from `@astryxdesign/theme-neutral` through `<Theme>`, never from `:root` overrides.
- A field with an error is marked `aria-invalid` and points at its error text, and Astryx reads field errors out through a live region.
- The success and error banners appear after a click, so the page also says them through Astryx's `useAnnounce` live region (WCAG 4.1.3 Status Messages).

Needs Node 22.22.2 or newer (the version in `.nvmrc` at the repository root): jsdom 31 and the Astryx command line tool both refuse older Node. The page posts through `@aliaszero/client/browser`, which is linked by path, so build the client first.

```
(cd ../../clients/js && npm ci && npm run build)
npm ci
npm test
npm run build
npx astryx doctor --built .
```

The admin side of AliasZero (conversations, revoke, setup checks) is the `aliaszero` command over SSH, not a web page, so it has no login to protect. See the main README.
