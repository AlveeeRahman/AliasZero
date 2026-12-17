// Package line is AliasZero Line, the transport between two AliasZero
// instances, and between an AliasZero client and its own server.
//
// Line carries mail over QUIC (RFC 9000) with TLS 1.3 inside it (RFC 9001).
// Each message gets its own QUIC stream, so a lost packet stalls only the
// message it belongs to. Over one TCP connection, a lost segment holds back
// every message behind it until the retransmission arrives, and the
// retransmission timer doubles after each loss (RFC 6298).
//
// The transport design follows H.-Y. Kwon, A. Kareti, K.-T. Kim, B. Ahn,
// A. R. Akash and T. Kim, "Disrupting IEEE 2030.5 Standard Distributed Energy
// Resources (DER) Networks: Head-of-Line Blocking", IEEE SmartGridComm 2026,
// DOI 10.1109/SMARTGRIDCOMM69338.2026.11801632. That paper names three
// head-of-line attacks on HTTP/1.1 over TCP. Line answers each one:
//
//   - Targeted packet drop: one stream per message (above).
//   - Heavy requests queued ahead of an urgent one: small messages are sent
//     at a higher RFC 9218 urgency than large ones, and each peer may have
//     only a few large messages open on the server at once.
//   - A tiny receive window or a very slow reader: QUIC flow control per
//     stream and per connection, a memory budget on the server, a minimum
//     read rate on every message and an idle timeout on every connection.
//
// Peers authenticate each other with pinned keys, the way WireGuard peers
// do: each instance has an Ed25519 identity key, and each side lists the
// other's pin. A DNS SRV record (RFC 2782) under the peer's mail domain says
// where its Line listener is. The record only says where to connect. The pin
// decides who the peer is, so a forged DNS answer can send Line somewhere
// else but cannot make AliasZero accept the wrong server.
package line
