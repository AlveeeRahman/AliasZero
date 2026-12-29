"""Draws the AliasZero workflow figures into docs/images/workflow/.

Run: python3 docs/images/src/figures.py   (needs Pillow)

Every fact in a figure is taken from the code named in the grey line at the bottom of its panel.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fig import Figure  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "workflow")
W = 1200


def reply_flow():
    f = Figure(W, 1698)
    f.heading("How a reply moves through AliasZero",
              "A customer writes to support@. AliasZero passes the mail to your own mailbox from a reply "
              "address. You press Reply, AliasZero checks that you wrote it, takes your address out, and "
              "sends it to the customer from support@.")
    f.lanes(194, [("Customer", "orange"), ("Cloudflare", "purple"), ("Your server", "blue"),
                  ("Your mailbox", "green")])
    f.off_line(272, "red dashed = a reply that fails a check is refused, and the reason goes to your mailbox")
    f.optional(300, "grey dashed = optional, off until you turn it on")

    # row 1
    x, y, w = f.card(1, 60, 340, 380, 180, "orange", "A customer writes", "Customer")
    f.body(x, y, "Jane writes to support@example.com from any mail app.", w)
    x, y, w = f.card(2, 480, 340, 660, 180, "purple", "Cloudflare takes the mail", "Cloudflare",
                     ref="workers/inbound/worker.js")
    f.bullets(x, y, ["Email Routing receives it for your domain.",
                     "The Email Worker posts it to your server, signed with your secret."], w,
              color="purple")
    f.line([(440, 430), (474, 430)])

    # row 2
    f.line([(785, 526), (785, 544), (330, 544), (330, 564)])
    f.label(800, 540, "HTTPS post, HMAC-SHA256 signed")
    x, y, w = f.card(3, 60, 568, 540, 290, "blue", "AliasZero opens the conversation", "Your server",
                     ref="internal/server/server.go, internal/relay/relay.go")
    f.bullets(x, y, ["Checks the signature, and that it was made in the last 5 minutes.",
                     "Drops bounces, loops and repeats of a mail it already passed on.",
                     "Finds Jane's open conversation, or opens one with its own reply address."], w,
              color="blue")
    x, y, w = f.card(0, 640, 568, 500, 290, "blue", "The mail shield cleans the mail",
                     "Your server, optional", ref="internal/shield/, ALIASZERO_SHIELD=on", dash=True)
    f.bullets(x, y, ["Builds the mail and its files again from their harmless parts.",
                     "Keeps the original when something was left out. You get it by answering the note.",
                     "With it off, the mail goes straight on."], w,
              color="blue")
    f.line([(600, 713), (634, 713)])

    # row 3
    f.line([(890, 864), (890, 884), (330, 884), (330, 904)])
    f.label(905, 880, "TLS 1.2 or later")
    x, y, w = f.card(4, 60, 908, 520, 210, "green", "It reaches your mailbox", "Your mailbox",
                     ref="internal/smtpout/smtp.go")
    y = f.body(x, y, "From: Jane via Support, at reply+<token>@example.com", w, color="green", weight=600)
    f.body(x, y, "Sent by your SMTP provider, or by AliasZero itself.", w)
    x, y, w = f.card(5, 620, 908, 520, 210, "green", "You answer", "Your mailbox")
    y = f.body(x, y, "Press Reply. Your mail provider signs the reply with DKIM.", w)
    f.body(x, y, "It goes to the reply address, so it comes back through Cloudflare (step 2).", w)
    f.line([(580, 1013), (614, 1013)])

    # row 4
    f.line([(880, 1124), (880, 1144), (600, 1144), (600, 1164)])
    x, y, w = f.card(6, 60, 1168, 1080, 324, "blue", "AliasZero checks the reply", "Your server",
                     ref="internal/relay/relay.go: checkOwnerMail()")
    f.box(x - 4, y - 14, w + 8, 106, "blue", "Sent on when all of these hold",
          ["From is in ALIASZERO_OWNERS, DKIM passes and signs Date and Message-ID, the reply address is in a "
           "signed To or Cc (or Microsoft signed it), and it is dated at most 7 days back and 1 day ahead."])
    f.box(x - 4, y + 102, w + 8, 82, "red", "Refused otherwise",
          ["An auto-reply is dropped. Anything else bounces, and a signed one sends you a note."], dash=True)

    # row 5
    f.line([(600, 1498), (600, 1516), (380, 1516), (380, 1532)])
    x, y, w = f.card(7, 60, 1536, 620, 130, "blue", "Your address is taken out", None,
                     ref="internal/relay/relay.go: scrubLeaks()")
    f.body(x, y - 6, "Your address becomes support@, and your name the support name.", w)
    x, y, w = f.card(8, 720, 1536, 420, 130, "orange", "Jane gets the answer", None)
    f.body(x, y - 6, "From support@example.com, in the same thread.", w)
    f.line([(680, 1601), (714, 1601)])
    f.save(os.path.join(OUT, "reply-flow.png"))


def start_confirm():
    f = Figure(W, 1240)
    f.heading("Write first with a start address",
              "To write to someone who has no conversation yet, or who wrote to your own mailbox, send your "
              "mail to a start address. AliasZero sends it from support@. When your provider does not sign "
              "the To line, AliasZero holds the mail until you confirm it.")
    f.lanes(194, [("You", "green"), ("Your server", "blue"), ("Customer", "orange")])
    f.off_line(272, "red dashed = held mail that is refused, with the reason")

    x, y, w = f.card(1, 60, 312, 520, 236, "green", "You write to a start address", "You",
                     ref="internal/relay/start.go: StartAddress()")
    y = f.body(x, y, "reply+new.jane=customer.example@example.com", w, color="green", weight=600)
    f.body(x, y, "The part after new. is the customer's address, with = in place of @.", w)
    x, y, w = f.card(2, 620, 312, 520, 236, "blue", "AliasZero checks that it is you", "Your server",
                     ref="internal/relay/start.go: ownerStart()")
    y = f.body(x, y, "The same checks as a reply: your address, DKIM, and a date in the last 7 days.", w)
    f.body(x, y, "It can't name your own mailbox or the support domain.", w)
    f.line([(580, 430), (614, 430)])

    f.line([(880, 554), (880, 574), (270, 574), (270, 598)])
    f.line([(880, 574), (830, 574), (830, 598)], arrow=False)
    f.line([(830, 580), (830, 598)])
    f.label(895, 568, "does your provider sign the To line?")

    x, y, w = f.card(3, 60, 602, 420, 236, "blue", "It signs To", "Your server",
                     ref="internal/relay/start.go: sendStart()")
    y = f.body(x, y, "Proton and iCloud sign the To line.", w)
    f.body(x, y, "The mail goes out at once.", w)
    x, y, w = f.card(4, 520, 602, 620, 370, "blue", "It does not sign To", "Your server",
                     ref="internal/relay/confirm.go: holdStart()")
    y = f.body(x, y, "Outlook.com and Microsoft 365 do not. AliasZero holds the mail and sends you a "
                     "note from:", w)
    y = f.body(x, y, "reply+ok.<token>@example.com", w, color="blue", weight=600)
    f.box(x - 4, y - 18, w + 8, 126, "red", "Refused when",
          ["ALIASZERO_OUTLOOK_START=refuse, the mail has no Message-ID, it was already used for "
           "another start address, or 20 notes went out in the last 24 hours."], dash=True)

    f.line([(830, 978), (830, 1010)])
    x, y, w = f.card(5, 520, 1014, 620, 196, "green", "You reply to the note", "You",
                     ref="internal/relay/confirm.go: ownerConfirm()")
    f.body(x, y, "Within 24 hours, from the mailbox that wrote the mail. What you write is not sent.", w)
    f.line([(270, 844), (270, 1010)])
    f.line([(520, 1112), (486, 1112)])
    x, y, w = f.card(6, 60, 1014, 420, 196, "orange", "Jane gets your mail", "Customer")
    f.body(x, y, "From support@example.com. Their answer comes to you through a reply address.", w)
    f.save(os.path.join(OUT, "start-confirm.png"))


def trust_boundaries():
    f = Figure(W, 1622)
    f.heading("Where each check happens",
              "Mail crosses four zones. Each arrow names the check made before the mail goes on. Your mail "
              "accounts and your server are yours to keep safe.")
    f.lanes(194, [("The internet", "orange"), ("Cloudflare", "purple"), ("Your server", "blue"),
                  ("Your mail accounts", "green")])
    f.off_line(272, "red dashed = what AliasZero can't protect")
    f.optional(300, "grey dashed = optional, off until you turn it on")

    x, y, w = f.card(1, 60, 340, 1080, 150, "orange", "Anyone can write to support@", "The internet")
    f.body(x, y, "A customer, or a stranger sending spam. Nothing here is trusted.", w)

    f.line([(600, 496), (600, 532)])
    f.label(615, 520, "MX records point to Cloudflare Email Routing")
    x, y, w = f.card(2, 60, 536, 1080, 180, "purple", "Cloudflare", "Cloudflare",
                     ref="workers/inbound/worker.js")
    f.bullets(x, y, ["Email Routing checks spam and DMARC, then hands the mail to the Email Worker.",
                     "The Worker posts only to an https:// address, with a secret of at least 32 characters."],
              w, color="purple")

    f.line([(600, 722), (600, 770)])
    f.label(615, 744, "HMAC-SHA256 with your secret, made in the last 5 minutes, each signature")
    f.label(615, 764, "used once, and Caddy lets in Cloudflare's addresses only")
    x, y, w = f.card(3, 60, 774, 1080, 336, "blue", "Your server", "Your server",
                     ref="internal/server/server.go, internal/seal/, internal/keystore/, internal/shield/box/")
    y = f.bullets(x, y, ["AliasZero listens on 127.0.0.1:8090. Only /aliaszero/inbound is open to the web.",
                         "The database is sealed with AES-256-GCM. Its key is in an encrypted system credential, away from it.",
                         "Settings and the secret are in /etc/aliaszero/env, mode 0640."], w, color="blue")
    f.box(x - 4, y - 14, w + 8, 110, "soft", "The mail shield, in a locked process of its own",
          ["It gets one mail, no settings and no keys. It has a time limit and a fixed amount of memory. On "
           "Linux 5.13 and newer it can't open files, and from Linux 6.7 it can't open network connections. "
           "A mail that makes it crash ends that process and nothing else."], dash=True)

    f.line([(320, 1116), (320, 1174)])
    f.label(335, 1140, "SMTP over TLS 1.2 or later,")
    f.label(335, 1162, "and a reply needs aligned DKIM")
    f.line([(800, 1116), (800, 1174)], color="soft", dash=True, both=True)
    f.label(815, 1140, "SSH, from your server only:")
    f.label(815, 1162, "a document goes, pixels come back")
    x, y, w = f.card(4, 60, 1178, 520, 262, "green", "Your mail accounts", "Your mail accounts")
    y = f.body(x, y, "Your SMTP provider sends as your domain, or AliasZero delivers the mail itself.", w)
    f.body(x, y, "Only your owner mailboxes can write as support@.", w)
    x, y, w = f.card(0, 620, 1178, 520, 262, "blue", "The scan room", "A second machine of yours, optional",
                     ref="scanroom/, ALIASZERO_SCANROOM_CMD", dash=True)
    f.bullets(x, y, ["Opens documents the shield can't build again.",
                     "Each one gets a container of its own in gVisor, with no network and no key, thrown away afterwards.",
                     "AliasZero makes a new PDF from the pixels."], w, color="blue")
    x, y, w = f.card(0, 60, 1474, 1080, 116, "red", "Out of reach", None, dash=True)
    f.body(x, y - 4, "A taken-over mailbox, Cloudflare account, SMTP provider or server. Use two-step sign-in "
                     "on each.", w)
    f.save(os.path.join(OUT, "trust-boundaries.png"))


def install_deploy():
    f = Figure(W, 1262)
    f.heading("Install and deploy in eight steps",
              "One command sets up your server. Then you make four changes in Cloudflare yourself. The "
              "installer never touches Cloudflare, DNS or your web server.")
    f.lanes(194, [("On your server", "blue"), ("In Cloudflare", "purple"), ("Your mailbox", "green")])
    f.off_line(272, "red dashed = a FAIL line from the doctor stops the service")
    f.optional(300, "grey dashed = optional")

    cw, ch, gap = 250, 232, 26
    xs = [60 + i * (cw + gap) for i in range(4)]
    steps = [
        ("Get the code", "blue", "git clone, then cd AliasZero. A clean checkout is required.", "deploy/install.sh"),
        ("Run install.sh", "blue", "Makes the aliaszero user, a new secret and the systemd service.", None),
        ("The doctor runs", "blue", "It checks settings, DNS and keys. WARN lines only warn.", "aliaszero doctor"),
        ("Add the Caddy block", "blue", "install.sh prints it, with Cloudflare's address ranges.",
         "deploy/Caddyfile.snippet"),
        ("Deploy the Worker", "purple", "npx wrangler deploy, then put the same secret into it.",
         "workers/inbound/"),
        ("Route a test address", "purple", "One Email Routing rule sends it to the Worker.", None),
        ("Send a test", "green", "Write to the test address, then press Reply in your mailbox.", None),
        ("Switch support@", "purple", "Add Subaddressing and a reply@ rule, then point support@ at the Worker.",
         None),
    ]
    y1, y2 = 340, 340 + ch + 60
    for i, (title, color, text, ref) in enumerate(steps):
        row = i // 4
        col = i % 4 if row == 0 else 3 - i % 4
        x0, y0 = xs[col], (y1 if row == 0 else y2)
        x, y, w = f.card(i + 1, x0, y0, cw, ch, color, title, None, ref=ref)
        last = f.body(x, y - 6, text, w, size=19, lh=24)
        if i == 2:
            f.rect(x - 8, last - 14, w + 16, 40, "red", fill="page", dash=True, r=8)
            f.text(x + 4, last + 13, "FAIL stops the service", 19, "red", 600)
    for c in range(3):
        f.line([(xs[c] + cw, y1 + ch / 2), (xs[c + 1] - 6, y1 + ch / 2)])
        f.line([(xs[c + 1], y2 + ch / 2), (xs[c] + cw + 6, y2 + ch / 2)])
    f.line([(xs[3] + cw / 2, y1 + ch + 6), (xs[3] + cw / 2, y2 - 6)])
    f.label(xs[3] + cw / 2 + 14, y1 + ch + 36, "now in Cloudflare")

    y3 = y2 + ch + 30
    x, y, w = f.card(0, 60, y3, 1080, 146, "blue", "A resolver on your server that checks DNSSEC", None,
                     ref="docs: Full setup, Optional: a DNSSEC-validating resolver", dash=True)
    f.body(x, y - 6, "For internal encryption and DANE. Install Unbound on 127.0.0.1:53, then set "
                     "ALIASZERO_PIPE_RESOLVER and ALIASZERO_DANE_RESOLVER to it.", w)

    x, y, w = f.card(0, 60, y3 + 172, 1080, 164, "black", "To update, pin the release", None)
    y = f.body(x, y - 6, "git fetch --force --tags origin, then git checkout --detach and the release's tag", w, gap=2)
    y = f.body(x, y, 'sudo ALIASZERO_COMMIT="$(git rev-parse HEAD)" ./deploy/install.sh, then sudo aliaszero doctor',
               w, gap=2)
    f.body(x, y, "It keeps /etc/aliaszero/env and the database, and installs the new program and service file.", w, color="soft")
    f.save(os.path.join(OUT, "install-deploy.png"))


def contact_forms():
    f = Figure(W, 1170)
    f.heading("A contact form on your own website",
              "The form posts to your own backend. Your backend calls the AliasZero client, which signs the "
              "mail and posts it to the relay. It reaches you like any other support mail. The secret stays "
              "on your server, never in the page.")
    f.lanes(194, [("Visitor", "orange"), ("Your backend", "purple"), ("Your server", "blue"),
                  ("Your mailbox", "green")])
    f.off_line(272, "red dashed = the form is refused with the reason, and nothing is sent")

    x, y, w = f.card(1, 60, 312, 380, 200, "orange", "A visitor fills in the form", "Visitor")
    f.body(x, y, "Name, email, subject and message, as JSON or a form post.", w)
    x, y, w = f.card(2, 480, 312, 660, 200, "purple", "The contact handler", "Your backend",
                     ref="clients/go/handler.go, clients/js, clients/python")
    f.bullets(x, y, ["Checks the Origin, a 64 KiB body limit and every field.",
                     "A filled honeypot field answers ignored and sends nothing."], w, color="purple")
    f.line([(440, 412), (474, 412)])

    f.line([(810, 518), (810, 538), (330, 538), (330, 558)])
    x, y, w = f.card(3, 60, 562, 540, 236, "purple", "The client builds and signs the mail", "Your backend",
                     ref="clients/go/message.go: BuildContactMessage()")
    y = f.body(x, y, "From is the visitor. To is your support address.", w)
    f.body(x, y, "It posts the mail to POST /inbound, signed like the Worker's posts.", w)
    x, y, w = f.card(4, 640, 562, 500, 236, "blue", "AliasZero passes it on", "Your server",
                     ref="api/openapi.yaml")
    f.body(x, y, "It checks the signature and forwards the mail to you, as it does for mail from "
                 "Cloudflare.", w)
    f.line([(600, 680), (634, 680)])

    f.line([(890, 804), (890, 824), (330, 824), (330, 844)])
    x, y, w = f.card(5, 60, 848, 540, 200, "green", "You answer", "Your mailbox")
    f.body(x, y, "Press Reply. The visitor gets it from support@.", w)
    x, y, w = f.card(0, 640, 848, 500, 200, "red", "Refused", None, dash=True)
    f.bullets(x, y, ["400 with the field errors.",
                     "422 when the relay refuses the mail.",
                     "502 for a problem on the server side, with no details in the answer."], w, color="red")
    f.text(60, 1104, "Clients: Go (clients/go), TypeScript for Node, Bun and Deno (clients/js), Python and", 19,
           "soft")
    f.text(60, 1130, "Django (clients/python). Any other language can sign the same call from api/openapi.yaml.",
           19, "soft")
    f.save(os.path.join(OUT, "contact-forms.png"))


if __name__ == "__main__":
    reply_flow()
    start_confirm()
    trust_boundaries()
    install_deploy()
    contact_forms()
