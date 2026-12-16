# Sending mail

AliasZero sends every forward and reply itself, straight to the recipient's mail servers on port 25 (RFC 5321). It signs each mail with its own DKIM key. There is no outside sending service and no account to make, so no third party keeps a copy of your mail.

- **TLS is always required.** AliasZero sends only after STARTTLS. A server that offers no STARTTLS, or a certificate that fails the check, leaves the mail in the queue to try again. Mail never goes out in plain text.
- **Certificates are checked.** With `ALIASZERO_DIRECT_TLS=verify` (the default) the certificate must be valid for the server's name. Where the recipient's domain publishes an MTA-STS policy (RFC 8461), the MX must match it. Where it publishes DANE TLSA records (RFC 7672) and you set `ALIASZERO_DANE_RESOLVER`, the certificate must match those records.
- **Nothing is lost while a server is down.** Mail that fails for now (a 4xx answer, no answer, no STARTTLS) waits in a queue in the database, sealed like the rest of it. It is tried again after 5 minutes, then with gaps that double up to 4 hours. After 4 days a customer's mail is given up and the owners get a "Delivery failed" notice. Mail for the owners' own mailboxes is never given up: the owners are told once, and it keeps being tried every 4 hours. `sudo aliaszero queue` lists the queue and `sudo aliaszero queue drop ID` removes one mail.
- **A refusal comes back at once.** A 5xx answer is not tried again. It is bounced to the person who sent it, as before.

There are two ways to run it. Pick the one that fits the machine AliasZero runs on.

| | Own server | Exit server |
| --- | --- | --- |
| When | The machine can open port 25 to the internet (most small VPS hosts once asked, a home server where the ISP allows it). | The machine's host blocks port 25 (most large clouds). |
| What you add | Nothing. | A small VPS that allows port 25, and a WireGuard tunnel to it. |
| Who sees what | Only the recipient's server. | The exit VPS sees which server you connect to and the EHLO greeting. The addresses and the mail travel inside TLS, so it can't read them. |
| SPF and reverse DNS | This machine's IP. | The exit VPS's IP. |

## 1. Check port 25

Run this on the machine AliasZero runs on. It asks Gmail's mail server for its greeting and sends nothing.

```sh
timeout 10 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25 && head -c 3 <&3' && echo " port 25 is open" || echo "port 25 is blocked"
```

`220 port 25 is open` means **own server** works. `port 25 is blocked` means you need an **exit server** (step 5). After setup, `aliaszero doctor` runs the same check against your own mailbox's servers, through the tunnel or proxy if you set one.

## 2. Make the DKIM key

The installer does this for you. By hand:

```sh
sudo aliaszero dkim-key /etc/aliaszero/dkim.pem
sudo chown root:aliaszero /etc/aliaszero/dkim.pem && sudo chmod 0640 /etc/aliaszero/dkim.pem
```

It prints a TXT record for `aliaszero._domainkey` on each of your domains. Add it at your DNS provider.

## 3. Publish SPF

The SPF record of each domain must list the public IP that mail leaves from: this machine for an own server, the exit VPS for an exit server. With nothing else sending for the domain:

```text
example.com.  TXT  "v=spf1 ip4:203.0.113.10 -all"
```

If other services send for the domain too, add `ip4:` to the record you have. A domain may have only one SPF record. Start DMARC at `p=none` and raise it once reports look clean.

## 4. Set reverse DNS and the EHLO name

Large mailbox providers refuse or bury mail from an IP address without reverse DNS. Set the reverse DNS (PTR) of the sending IP to a host name such as `mail.example.com`, and add an A record that points that name back to the same IP. Most hosts set PTR in their control panel, some by a support ticket. Then tell AliasZero to use that name in EHLO:

```text
ALIASZERO_EHLO_NAME=mail.example.com
```

Run `sudo aliaszero doctor`. It checks the DKIM record, the SPF record and port 25.

## 5. Exit server

AliasZero stays where it is. Only its outgoing port 25 goes through a WireGuard tunnel to a small VPS that allows port 25, and leaves from there. Incoming mail does not change.

### Pick a VPS

Any small Linux VPS works if its host allows outgoing port 25 and lets you set reverse DNS. Many low-cost hosts open port 25 on request. DartNode is one example: its help page says port 25 is "disabled until requested" on all services, IPv4 and IPv6, and opened from **SMTP Request** in its dashboard, and it recommends a matching PTR record ([DartNode's page](https://help.dartnode.com/faq/can-i-send-smtp-traffic-using-my-vps)). Ask for port 25 before you start, then do step 4 for the VPS's IP.

### The tunnel

Install WireGuard on both machines (`sudo apt install wireguard nftables`) and make a key pair on each with `wg genkey | tee private.key | wg pubkey > public.key`. The examples use `10.8.0.1` for the exit and `10.8.0.2` for the AliasZero machine. Change `eth0` to each machine's own network interface (`ip route get 1.1.1.1` shows it).

On the **exit VPS**, `/etc/wireguard/wg0.conf`. It forwards only port 25 from the tunnel and nothing else:

```ini
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <exit private key>
PostUp = sysctl -w net.ipv4.ip_forward=1
PostUp = nft -f /etc/wireguard/exit25.nft
PostDown = nft delete table inet exit25

[Peer]
PublicKey = <AliasZero machine public key>
AllowedIPs = 10.8.0.2/32
```

`/etc/wireguard/exit25.nft`:

```text
table inet exit25 {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "wg0" oifname "eth0" tcp dport 25 accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    ip saddr 10.8.0.0/24 oifname "eth0" masquerade
  }
}
```

Open UDP 51820 in the exit's firewall, then `sudo systemctl enable --now wg-quick@wg0`.

On the **AliasZero machine**, `/etc/wireguard/wg0.conf`. `Table = off` keeps all other traffic on its normal route. The rules mark outgoing port 25 and send only that through the tunnel:

```ini
[Interface]
Address = 10.8.0.2/24
PrivateKey = <AliasZero machine private key>
Table = off
PostUp = sysctl -w net.ipv4.conf.all.rp_filter=2
PostUp = nft -f /etc/wireguard/via25.nft
PostUp = ip rule add fwmark 0x25 table 125 && ip route add default dev wg0 table 125
PostDown = ip rule del fwmark 0x25 table 125; nft delete table inet via25

[Peer]
PublicKey = <exit public key>
Endpoint = <exit public IP>:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

`/etc/wireguard/via25.nft`. If the exit has no IPv6, the last rule makes IPv6 port 25 fail at once, so AliasZero uses IPv4:

```text
table inet via25 {
  chain output {
    type route hook output priority mangle; policy accept;
    meta nfproto ipv4 tcp dport 25 meta mark set 0x25
    meta nfproto ipv6 tcp dport 25 reject with tcp reset
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "wg0" masquerade
  }
}
```

Then `sudo systemctl enable --now wg-quick@wg0` and run the port 25 check from step 1 again. It should now say open. `sudo aliaszero doctor` should too. AliasZero needs no setting for this: the tunnel carries port 25 for it.

### Or a SOCKS5 proxy

If you can't change routing on the AliasZero machine, run a SOCKS5 proxy on the exit VPS, bound to the tunnel address only (for example Dante or microsocks listening on `10.8.0.1:1080`), and set:

```text
ALIASZERO_SOCKS5=10.8.0.1:1080
```

`socks5://user:password@host:port` works too. Only port 25 connections use the proxy. Bind it to the tunnel and never to the public IP, or anyone could send mail through it.

### Hosts that block port 25

What their own pages say:

| Host | Port 25 out | How to open it |
| --- | --- | --- |
| Microsoft Azure | Blocked on every subscription type except Enterprise Agreement and Microsoft Customer Agreement for enterprise. Enterprise Dev/Test is blocked by default. | Dev/Test can ask through Diagnose and Solve in the portal. For other types, read the page. [Microsoft's page](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-network/troubleshoot-outbound-smtp-connectivity) |
| Google Cloud | Blocked to addresses outside your network, with some projects as exceptions. | Read the page for the exceptions. [Google's page](https://docs.cloud.google.com/compute/docs/tutorials/sending-mail) |
| AWS EC2 | Blocked by default for accounts not on an allow list. | Fill in AWS's request form, one per region. [AWS's page](https://repost.aws/knowledge-center/ec2-port-25-throttle) |
| DigitalOcean | Ports 25, 465 and 587 blocked on all Droplets. | Read the page for the current rule. [DigitalOcean's page](https://docs.digitalocean.com/support/why-is-smtp-blocked/) |
| Hetzner Cloud | Ports 25 and 465 blocked on all cloud servers. | After a month and the first paid invoice, send a limit request. [Hetzner's page](https://docs.hetzner.com/cloud/servers/faq/) |
| Vultr | Blocked on new instances. | Support ticket, judged case by case. [Vultr's page](https://docs.vultr.com/support/products/compute/instances/why-is-smtp-blocked) |
| DartNode | Disabled until requested, on all services, IPv4 and IPv6. | SMTP Request in the dashboard. [DartNode's page](https://help.dartnode.com/faq/can-i-send-smtp-traffic-using-my-vps) |

These were read in December 2026. Hosts change their rules, so check your own host's page.

## 6. DANE (optional)

Some receiving domains sign their DNS with DNSSEC and publish TLSA records for their mail servers. To check them, run a validating resolver on the AliasZero machine, such as Unbound (`sudo apt install unbound`, it validates by default), and set:

```text
ALIASZERO_DANE_RESOLVER=127.0.0.1:53
```

AliasZero then asks it for the MX and TLSA records with the DNSSEC bit set. Where the answer is validated and has usable records (DANE-EE or DANE-TA), the server's certificate must match them, and MTA-STS is not needed for that domain (RFC 8461 section 2). A failed DNSSEC check is a temporary failure, so that mail waits in the queue.

## Moving from 1.x

AliasZero 2 has no SMTP relay. A settings file with `ALIASZERO_SMTP_HOST`, `ALIASZERO_SMTP_PORT`, `ALIASZERO_SMTP_USERNAME` or `ALIASZERO_SMTP_PASSWORD` stops the service with an error that names the line, so mail never switches route without you knowing. Do steps 1 to 5 first, then remove those lines, add `ALIASZERO_SEND=direct` and `ALIASZERO_DKIM_KEY`, and restart. `ALIASZERO_SMTP_PQ`, `ALIASZERO_SMTP_IDEMPOTENCY` and `ALIASZERO_EVENTS_SECRET` are ignored, and the doctor lists them so you can remove them.
