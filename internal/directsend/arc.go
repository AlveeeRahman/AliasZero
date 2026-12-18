package directsend

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// seal adds one ARC set (RFC 8617) to raw, which must already carry our
// DKIM-Signature. results is the Authentication-Results value of the edge
// that received the original message, which the relay trusts. The forward
// is a new message built by the relay and carries none of the original's
// ARC fields, so this is instance 1 and the chain validation is cv=none
// (RFC 8617 section 5.1.1).
//
// The ARC-Message-Signature covers the same fields as our DKIM signature
// plus the DKIM-Signature itself, with relaxed canonicalization for header
// and body. The ARC-Seal covers the three ARC fields of the set, relaxed,
// with its own b= empty (section 5.1.1).
func (d *DKIM) seal(domain string, raw []byte, results string, now time.Time) ([]byte, error) {
	// ARC verifiers in use take rsa-sha256 only (dkimpy 1.1.8 refuses
	// ed25519-sha256 in an ARC set), so an Ed25519 key signs DKIM and
	// adds no set rather than one that every check would call broken.
	if _, ok := d.Key.Public().(*rsa.PublicKey); !ok || results == "" {
		return raw, nil
	}
	const alg = "rsa-sha256"
	head, body := splitMessage(raw)
	fields := headerFields(head)
	t := strconv.FormatInt(now.Unix(), 10)

	aar := foldField("ARC-Authentication-Results: i=1; " + results)

	present := map[string]int{}
	for _, f := range fields {
		present[f.lower]++
	}
	var keys []string
	for _, k := range append([]string{"DKIM-Signature"}, signedHeaders...) {
		for i := 0; i < present[strings.ToLower(k)]; i++ {
			keys = append(keys, k)
		}
	}
	keys = append(keys, "From")
	bh := sha256.Sum256(relaxedBody(body))
	// h= gets a space after each colon (RFC 6376 section 3.5 allows folding
	// white space there), so foldField can break a long list. The spaces are
	// in the field before it is signed, and a fold at a space leaves the
	// relaxed form as it was, so the signature still covers what is sent.
	ams := "ARC-Message-Signature: i=1; a=" + alg + "; c=relaxed/relaxed; d=" + domain +
		"; s=" + d.Selector + "; t=" + t + "; h=" + strings.Join(keys, ": ") +
		"; bh=" + base64.StdEncoding.EncodeToString(bh[:]) + "; b="
	var signed bytes.Buffer
	for _, f := range pick(fields, keys) {
		signed.WriteString(relaxedHeader(f.raw))
	}
	signed.WriteString(strings.TrimSuffix(relaxedHeader(ams), "\r\n"))
	b, err := d.signDigest(signed.Bytes())
	if err != nil {
		return nil, fmt.Errorf("arc message signature: %w", err)
	}
	// The seal covers the AMS as it is written, folds included, since the
	// spaces a fold leaves inside b= stay in its relaxed form.
	ams = foldField(ams + b)

	as := "ARC-Seal: i=1; a=" + alg + "; cv=none; d=" + domain + "; s=" + d.Selector + "; t=" + t + "; b="
	signed.Reset()
	signed.WriteString(relaxedHeader(aar))
	signed.WriteString(relaxedHeader(ams))
	signed.WriteString(strings.TrimSuffix(relaxedHeader(as), "\r\n"))
	b, err = d.signDigest(signed.Bytes())
	if err != nil {
		return nil, fmt.Errorf("arc seal: %w", err)
	}
	as = foldField(as + b)

	var out bytes.Buffer
	for _, h := range []string{as, ams, aar} {
		out.WriteString(h)
	}
	out.Write(raw)
	return out.Bytes(), nil
}

// signDigest signs the SHA-256 of data as a b= value. RSA signs it as
// RSASSA-PKCS1-v1_5 (RFC 6376 section 3.3.1). Ed25519 signs the 32-byte
// hash itself with PureEdDSA (RFC 8463 section 3).
func (d *DKIM) signDigest(data []byte) (string, error) {
	h := sha256.Sum256(data)
	opts := crypto.Hash(crypto.SHA256)
	if _, ok := d.Key.Public().(ed25519.PublicKey); ok {
		opts = crypto.Hash(0)
	}
	sig, err := d.Key.Sign(rand.Reader, h[:], opts)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

type field struct {
	lower string // field name in lower case
	raw   string // the whole field with its folds and final CRLF
}

// splitMessage splits raw at the blank line after the header block.
func splitMessage(raw []byte) (head, body []byte) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[:i+2], raw[i+4:]
	}
	return raw, nil
}

// headerFields lists the fields of a CRLF header block in order.
func headerFields(head []byte) []field {
	var out []field
	for _, line := range strings.SplitAfter(string(head), "\r\n") {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1].raw += line
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		out = append(out, field{lower: strings.ToLower(strings.TrimSpace(name)), raw: line})
	}
	return out
}

// pick returns the fields named in keys, each name taken from the bottom of
// the header upward as many times as it is listed (RFC 6376 section 5.4.2).
// A name listed more often than it appears adds nothing for the extra.
func pick(fields []field, keys []string) []field {
	used := map[string]int{}
	var out []field
	for _, k := range keys {
		lk := strings.ToLower(k)
		seen := 0
		for i := len(fields) - 1; i >= 0; i-- {
			if fields[i].lower != lk {
				continue
			}
			if seen == used[lk] {
				out = append(out, fields[i])
				break
			}
			seen++
		}
		used[lk]++
	}
	return out
}

// relaxedHeader is the relaxed canonical form of one field, ending in CRLF
// (RFC 6376 section 3.4.2).
func relaxedHeader(f string) string {
	name, value, _ := strings.Cut(f, ":")
	value = strings.NewReplacer("\r\n", "", "\r", "", "\n", "").Replace(value)
	value = strings.Join(strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' }), " ")
	return strings.ToLower(strings.TrimRight(name, " \t")) + ":" + value + "\r\n"
}

// relaxedBody is the relaxed canonical form of a CRLF body (RFC 6376
// section 3.4.4): runs of space and tab become one space, trailing ones go,
// empty lines at the end go, and a body that is not empty ends in CRLF.
func relaxedBody(body []byte) []byte {
	lines := strings.Split(string(body), "\r\n")
	for i, l := range lines {
		l = strings.Join(strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' }), " ")
		if l != "" && (strings.HasPrefix(lines[i], " ") || strings.HasPrefix(lines[i], "\t")) {
			l = " " + l
		}
		lines[i] = l
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}

// foldField writes a field with folds so no line passes 78 characters where
// it can be avoided (RFC 5322 section 2.2.3). It breaks only at a space
// that is already there, or inside a b= or bh= value, where RFC 6376
// section 3.5 lets folding white space stand anywhere. An h= list breaks
// at the spaces seal writes after its colons, where white space is allowed.
func foldField(f string) string {
	var out strings.Builder
	line := 0
	for i, word := range strings.Split(f, " ") {
		if i > 0 {
			if line+1+len(word) > 76 {
				out.WriteString("\r\n ")
				line = 1
			} else {
				out.WriteByte(' ')
				line++
			}
		}
		// Decide once: after the first cut the rest no longer starts with b=.
		breakable := isBreakable(word)
		for len(word) > 76 && breakable {
			cut := 72 - line
			if cut < 20 {
				out.WriteString("\r\n ")
				line, cut = 1, 72
			}
			out.WriteString(word[:cut])
			out.WriteString("\r\n ")
			word, line = word[cut:], 1
		}
		out.WriteString(word)
		line += len(word)
	}
	out.WriteString("\r\n")
	return out.String()
}

// isBreakable reports whether a long word is a b= or bh= value.
func isBreakable(w string) bool {
	return strings.HasPrefix(w, "b=") || strings.HasPrefix(w, "bh=")
}
