package line

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ALPN is the TLS application protocol of Line. A server that answers with
// anything else is not a Line peer.
const ALPN = "aliaszero-line/1"

// ALPN2 is Line with a post-quantum server identity, since 2.1.0. The frames
// are the same as ALPN's. A server that agrees to ALPN2 proves itself with
// its ML-DSA-65 certificate, so a client asks for it only when it knows the
// server's ML-DSA pin, and then asks for nothing else, which stops an
// attacker from steering it back to the Ed25519 certificate.
const ALPN2 = "aliaszero-line/2"

// MaxMessage is the largest message Line carries, the same 25 MiB limit as
// the HTTP inbound hook and Cloudflare Email Routing.
const MaxMessage = 25 << 20

// maxAddress bounds the envelope addresses. RFC 5321 section 4.5.3.1.3
// limits a path to 256 octets.
const maxAddress = 256

var magic = [4]byte{'A', 'Z', 'L', '1'}

// Envelope is one message on one stream.
type Envelope struct {
	From, Rcpt string
	Raw        []byte
}

// header is magic, then the lengths of From, Rcpt and Raw.
const headerSize = 4 + 2 + 2 + 4

// writeEnvelope writes the request side of a stream: a fixed header, the two
// addresses and the message, byte for byte as given.
func writeEnvelope(w io.Writer, e Envelope) error {
	if len(e.From) > maxAddress || len(e.Rcpt) > maxAddress {
		return errors.New("line: address too long")
	}
	if len(e.Raw) > MaxMessage {
		return errors.New("line: message too large")
	}
	var h [headerSize]byte
	copy(h[:4], magic[:])
	binary.BigEndian.PutUint16(h[4:], uint16(len(e.From)))
	binary.BigEndian.PutUint16(h[6:], uint16(len(e.Rcpt)))
	binary.BigEndian.PutUint32(h[8:], uint32(len(e.Raw)))
	for _, b := range [][]byte{h[:], []byte(e.From), []byte(e.Rcpt), e.Raw} {
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return nil
}

// readHeader reads the fixed header and both addresses, and returns the
// length of the message that follows.
func readHeader(r io.Reader) (from, rcpt string, size int, err error) {
	var h [headerSize]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return "", "", 0, err
	}
	if [4]byte(h[:4]) != magic {
		return "", "", 0, errors.New("line: not a Line envelope")
	}
	fl := int(binary.BigEndian.Uint16(h[4:]))
	rl := int(binary.BigEndian.Uint16(h[6:]))
	size = int(binary.BigEndian.Uint32(h[8:]))
	if fl > maxAddress || rl == 0 || rl > maxAddress {
		return "", "", 0, errors.New("line: bad address length")
	}
	if size > MaxMessage {
		return "", "", 0, errTooLarge
	}
	addr := make([]byte, fl+rl)
	if _, err = io.ReadFull(r, addr); err != nil {
		return "", "", 0, err
	}
	from, rcpt = string(addr[:fl]), string(addr[fl:])
	if !plainAddress(from) || !plainAddress(rcpt) {
		return "", "", 0, errBadAddress
	}
	return from, rcpt, size, nil
}

// plainAddress reports whether an envelope address is valid UTF-8 with no
// spaces or control characters. The addresses go into logs, a header line
// (authResults) and DNS names, where a CR, LF or NUL could do harm.
func plainAddress(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c <= ' ' || c == 0x7f || (c >= 0x80 && c < 0xa0) {
			return false
		}
	}
	return true
}

var (
	errTooLarge   = errors.New("line: message too large")
	errBadAddress = errors.New("line: bad envelope address")
)

// Reply is the server's answer on a stream, with SMTP reply codes: 2xx
// delivered, 4xx try again later, 5xx refused for good.
type Reply struct {
	Code int
	Text string
}

func (r Reply) Error() string { return fmt.Sprintf("line peer answered %d %s", r.Code, r.Text) }

// Temporary reports a 4xx answer.
func (r Reply) Temporary() bool { return r.Code >= 400 && r.Code < 500 }

func writeReply(w io.Writer, code int, text string) error {
	text = strings.Map(func(c rune) rune {
		if c < ' ' || c == 0x7f {
			return ' '
		}
		return c
	}, text)
	if len(text) > 512 {
		text = text[:512]
	}
	_, err := fmt.Fprintf(w, "%03d %s\n", code, text)
	return err
}

func readReply(r io.Reader) (Reply, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 1024)).ReadString('\n')
	if err != nil {
		return Reply{}, fmt.Errorf("line: no answer from peer: %w", err)
	}
	code, text, _ := strings.Cut(strings.TrimRight(line, "\n"), " ")
	n, err := strconv.Atoi(code)
	if err != nil || n < 200 || n > 599 || len(code) != 3 {
		return Reply{}, errors.New("line: malformed answer from peer")
	}
	return Reply{Code: n, Text: text}, nil
}
