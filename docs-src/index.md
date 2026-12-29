# AliasZero documentation

AliasZero lets you answer `support@yourdomain` from the mailbox you already use. A customer writes to support. The mail reaches your Outlook, Proton or iCloud inbox. You press Reply, and the customer gets your answer from `support@yourdomain`, in the same thread. Your own address never reaches them.

It is a small Go server and a Cloudflare Email Worker that you run yourself. With Cloudflare Email Routing and a free SMTP plan, the server you run it on is the only cost. These pages cover release 2.2.3. AliasZero is supported in English only.

::::{grid} 1 2 2 3
:gutter: 3

:::{grid-item-card} Get started
:link: get-started
:link-type: doc

What you need, the one-command install, and the first test mail.
:::

:::{grid-item-card} How it works
:link: concepts
:link-type: doc

Reply addresses, start addresses, the Outlook confirmation note, and what the server keeps.
:::

:::{grid-item-card} Setup guide
:link: setup
:link-type: doc

Every step by hand: DNS, the server, Caddy, the Worker, Email Routing, a test, then the switch.
:::

:::{grid-item-card} Any host and sending service
:link: setup-any-host
:link-type: doc

Test your host's ports, pick a way to send, set up your sending service and check each step.
:::

:::{grid-item-card} Deploy checklist
:link: deploy-checklist
:link-type: doc

Five Cloudflare and web server settings that are yours, each with a safe default and an undo.
:::

:::{grid-item-card} Settings
:link: configuration
:link-type: doc

Every `ALIASZERO_*` setting and every Worker variable, with its default.
:::

:::{grid-item-card} Command line
:link: command-line
:link-type: doc

`doctor`, `check`, `threads` and the rest, with what each line of the doctor means.
:::

:::{grid-item-card} Contact form clients
:link: clients
:link-type: doc

The Go, TypeScript and Python clients, with handlers, errors and answers.
:::

:::{grid-item-card} HTTP API
:link: http-api
:link-type: doc

The one signed call, `POST /inbound`, its signature and every answer.
:::

:::{grid-item-card} Troubleshooting
:link: troubleshooting
:link-type: doc

What each bounce means and what to change.
:::

:::{grid-item-card} Security
:link: security
:link-type: doc

What AliasZero protects, the maths behind each check, and the ATT&CK map.
:::

:::{grid-item-card} Encryption
:link: encryption
:link-type: doc

TLS on every hop, MTA-STS, and how mail a customer encrypts passes through.
:::

:::{grid-item-card} Version 2: A, B and Line
:link: version-2
:link-type: doc

AliasZero's own encryption between two servers, and QUIC without head-of-line blocking, step by step.
:::

:::{grid-item-card} Release notes
:link: release-notes
:link-type: doc

What changed in 2.2.3, 2.2.2, 2.2.1, 2.2.0, 2.1.1, 2.1.0, 2.0, 1.7, 1.6, 1.5 and 1.0.
:::
::::

AliasZero version 2 is a tribute from the future Pirate King to his big brother, Dr. Hee-Yong Kwon. The head-of-line blocking work and the QUIC integration in version 2 are Mr. Pirate's gift to his big brother, Dr. Hee-Yong Kwon. [Version 2: A, B and Line](version-2.md) says more.

AliasZero is open source under the MIT licence. The code is at [github.com/AlveeeRahman/AliasZero](https://github.com/AlveeeRahman/AliasZero).

```{toctree}
:hidden:
:maxdepth: 1

get-started
concepts
setup
setup-any-host
sending
deploy-checklist
configuration
command-line
clients
http-api
troubleshooting
mail-shield
safe-copy
security
encryption
mail-hosting
version-2
release-notes
```
