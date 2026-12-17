// Package pipe is the AliasZero owner pipe: how two AliasZero instances that
// have never swapped keys find and trust each other, and how mail between
// them stays sealed when it has to travel by SMTP.
//
// Two parts, called A and B in docs/V2-OWNER-PIPE.md:
//
// A, trust through DNS. A domain says where its Line key is published with a
// TXT record, _aliaszero.<domain> "v=AZ1; id=...", in the style of MTA-STS
// (RFC 8461). The policy file it points to, served over HTTPS at
// https://aliaszero.<domain>/.well-known/aliaszero.txt, names the domain's
// Line key and its sealing keys. A zone that is DNSSEC signed can also
// publish the Line key as a DANE record (RFC 6698, usage 3 selector 1
// matching type 1), which is the same SHA-256 of the SubjectPublicKeyInfo
// that Line already pins. A pin set by hand in ALIASZERO_LINE_PEERS always
// wins, then DANE, then the policy file.
//
// B, the sealed envelope. Each message to a domain that publishes a sealing
// key is sealed with HPKE (RFC 9180) using MLKEM768-X25519 (draft-ietf-hpke-pq)
// before it leaves, and is opened only by the receiving AliasZero. A message
// that falls back from Line to SMTP stays sealed, so the SMTP relay and the
// receiving mail host carry only ciphertext. A sealing key is signed by the
// domain's Line key, so it is trusted exactly as far as the Line key is.
//
// What this does not do: it can't seal mail to a domain that does not run
// AliasZero, and the receiving AliasZero still hands the opened message to
// its own SMTP relay and on to the owner's mailbox provider, which read it.
// Since 2.1.0 each signature is an Ed25519 and ML-DSA-65 pair. The limits are listed in
// docs/V2-OWNER-PIPE.md.
package pipe
