package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// LookupTXT resolves DNS TXT records. Tests pass a stub.
type LookupTXT func(domain string) ([]string, error)

// VerifyOwner reports whether raw carries a valid DKIM signature from the
// domain of its From address (relaxed alignment, as DMARC uses). A reply that
// fails this could have been written by anyone who knows the reply address.
func VerifyOwner(raw []byte, fromDomain string, lookup LookupTXT) error {
	_, err := verifyOwner(raw, fromDomain, lookup)
	return err
}

// maxSignatures is how many DKIM signatures one message may carry. Each one
// costs a DNS query, and a real reply has one or two. Mail with more is
// refused.
const maxSignatures = 5

// maxAligned is how many signatures aligned with the From domain are
// verified. Each one hashes the whole body (RFC 6376 section 3.7), and a
// real reply carries one or two: Gmail and Proton sign once, Microsoft 365
// and Google Workspace sometimes twice. A signature for any other domain
// can't make the mail an owner's, so it is not verified at all when a mail
// carries more than maxAligned signatures. A stranger then makes the relay
// hash a large body at most twice, not five times.
const maxAligned = 2

// DKIM key lookups get their own timeouts, so a name server that answers
// slowly on purpose can't hold the relay for the resolver's full retry
// time on every signature.
var (
	dkimLookupTimeout = 3 * time.Second // one TXT lookup
	dkimLookupBudget  = 6 * time.Second // all the lookups of one mail
	txtResolver       interface {
		LookupTXT(ctx context.Context, name string) ([]string, error)
	} = net.DefaultResolver
)

// errLookupBudget means the mail's DKIM lookups took longer than
// dkimLookupBudget.
var errLookupBudget = errors.New("dkim: key lookups took too long")

// boundedLookup is lookup, or the system resolver when lookup is nil, with
// the timeouts above.
func boundedLookup(lookup LookupTXT) LookupTXT {
	deadline := time.Now().Add(dkimLookupBudget)
	return func(name string) ([]string, error) {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, errLookupBudget
		}
		if lookup != nil {
			return lookup(name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), min(left, dkimLookupTimeout))
		defer cancel()
		return txtResolver.LookupTXT(ctx, name)
	}
}

// verifyOwner also returns the aligned signature, so the caller can tell
// which headers the owner's provider vouched for and when it signed.
func verifyOwner(raw []byte, fromDomain string, lookup LookupTXT) (*dkim.Verification, error) {
	opts := &dkim.VerifyOptions{MaxVerifications: maxSignatures, LookupTXT: boundedLookup(lookup)}
	raw = alignedOnly(raw, fromDomain)
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(raw), opts)
	if errors.Is(err, dkim.ErrTooManySignatures) {
		return nil, fmt.Errorf("dkim: more than %d signatures", maxSignatures)
	}
	if err != nil {
		return nil, fmt.Errorf("dkim: %w", err)
	}
	if len(vs) == 0 {
		return nil, fmt.Errorf("dkim: no signature")
	}
	var seen []string
	for _, v := range vs {
		if v.Err != nil {
			seen = append(seen, v.Domain+" (invalid)")
			continue
		}
		if !signsFrom(v.HeaderKeys) {
			seen = append(seen, v.Domain+" (From not signed)")
			continue
		}
		if aligned(v.Domain, fromDomain) {
			return v, nil
		}
		seen = append(seen, v.Domain+" (not aligned)")
	}
	return nil, fmt.Errorf("dkim: no aligned signature for %s: %s", fromDomain, strings.Join(seen, ", "))
}

func signsFrom(keys []string) bool { return signs(keys, "from") }

func signs(keys []string, name string) bool {
	for _, k := range keys {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return true
		}
	}
	return false
}

// aligned is relaxed DMARC alignment without a public suffix list: the
// signing domain equals the From domain or one is a subdomain of the other,
// and the shorter one still has a dot (so "com" never aligns with anything).
func aligned(d, from string) bool {
	d, from = domainKey(strings.TrimSuffix(d, ".")), domainKey(strings.TrimSuffix(from, "."))
	if d == from {
		return true
	}
	short, long := d, from
	if len(short) > len(long) {
		short, long = long, short
	}
	return strings.Contains(short, ".") && strings.HasSuffix(long, "."+short)
}

// LookupCNAME resolves a DNS name to its canonical name, following CNAMEs.
// Tests pass a stub.
type LookupCNAME func(name string) (string, error)

func systemCNAME(name string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupCNAME(ctx, name)
}

// microsoftConsumer holds the first labels of Microsoft's consumer mail
// domains. They sign with d= set to the sender's own domain, for example
// d=outlook.com, d=hotmail.com or d=msn.com, with selector1.
var microsoftConsumer = map[string]bool{"outlook": true, "hotmail": true, "live": true, "msn": true}

// microsoftSigned reports whether the verified owner signature v was made by
// Microsoft. That is so when its domain is a Microsoft consumer domain
// (outlook.com, hotmail.co.uk, ...), a Microsoft 365 initial domain
// (*.onmicrosoft.com), or a custom domain whose selector record is a CNAME to
// Microsoft's DKIM keys (*.onmicrosoft.com in the old format,
// *.dkim.mail.microsoft in the format used since May 2025). The selector
// comes from the DKIM-Signature headers with v's domain. Only the owner's
// own DNS can point a selector there, so this can't be faked by a sender.
func microsoftSigned(msg *Message, v *dkim.Verification, lookup LookupCNAME) bool {
	d := strings.ToLower(strings.TrimSuffix(v.Domain, "."))
	if label, rest, ok := strings.Cut(d, "."); ok && microsoftConsumer[label] && consumerSuffix(rest) {
		return true
	}
	if strings.HasSuffix(d, ".onmicrosoft.com") {
		return true
	}
	if lookup == nil {
		lookup = systemCNAME
	}
	seen := map[string]bool{}
	for _, h := range msg.Header.Values("DKIM-Signature") {
		tags := dkimTags(h)
		s := strings.ToLower(tags["s"])
		if !strings.EqualFold(strings.TrimSuffix(tags["d"], "."), d) || s == "" || seen[s] || len(seen) >= 2 {
			continue
		}
		seen[s] = true
		target, err := lookup(s + "._domainkey." + d)
		if err != nil {
			continue
		}
		target = strings.ToLower(strings.TrimSuffix(target, "."))
		if strings.HasSuffix(target, ".onmicrosoft.com") || strings.HasSuffix(target, ".dkim.mail.microsoft") {
			return true
		}
	}
	return false
}

// consumerSuffix accepts the endings of Microsoft's consumer domains: com,
// a two letter country code, or co. or com. before one (hotmail.co.uk).
func consumerSuffix(rest string) bool {
	if rest == "com" {
		return true
	}
	first, cc, two := strings.Cut(rest, ".")
	if !two {
		cc, first = first, ""
	}
	if first != "" && first != "co" && first != "com" {
		return false
	}
	return len(cc) == 2 && cc[0] >= 'a' && cc[0] <= 'z' && cc[1] >= 'a' && cc[1] <= 'z'
}

// dkimTags reads the tag=value list of a DKIM-Signature header.
func dkimTags(h string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(h, ";") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		tags[strings.TrimSpace(k)] = strings.Join(strings.Fields(val), "")
	}
	return tags
}

// headerLen is the length of raw's header block, up to and with the empty
// line, or len(raw) when there is none.
func headerLen(raw []byte) int {
	end, sep := headerEnd(raw)
	if end < 0 {
		return len(raw)
	}
	return min(len(raw), end+sep)
}

// alignedOnly returns raw with its DKIM-Signature fields cut down to the
// first maxAligned whose d= aligns with fromDomain, when it carries more
// than maxAligned of them. The fields kept are byte for byte the same, and
// so is the body, so their signatures verify as before. A mail with more
// than maxSignatures signatures is left whole, so it is still refused.
func alignedOnly(raw []byte, fromDomain string) []byte {
	n := headerLen(raw)
	head, body := raw[:n], raw[n:]
	var fields [][]byte
	sigs := 0
	for len(head) > 0 {
		i := bytes.IndexByte(head, '\n')
		line := head
		if i >= 0 {
			line = head[:i+1]
		}
		head = head[len(line):]
		if len(fields) > 0 && (line[0] == ' ' || line[0] == '\t') {
			fields[len(fields)-1] = append(fields[len(fields)-1], line...)
			continue
		}
		fields = append(fields, append([]byte(nil), line...))
		if dkimField(line) {
			sigs++
		}
	}
	if sigs <= maxAligned || sigs > maxSignatures {
		return raw
	}
	out := make([]byte, 0, len(raw))
	kept := 0
	for _, f := range fields {
		if dkimField(f) {
			if kept >= maxAligned || !aligned(sigDomain(f), fromDomain) {
				continue
			}
			kept++
		}
		out = append(out, f...)
	}
	return append(out, body...)
}

func dkimField(line []byte) bool {
	name, _, ok := bytes.Cut(line, []byte(":"))
	return ok && strings.EqualFold(strings.TrimSpace(string(name)), "DKIM-Signature")
}

// sigDomain is the d= tag of a DKIM-Signature field.
func sigDomain(field []byte) string {
	_, v, _ := bytes.Cut(field, []byte(":"))
	for _, tag := range strings.Split(string(v), ";") {
		k, val, ok := strings.Cut(tag, "=")
		if ok && strings.TrimSpace(k) == "d" {
			return strings.Join(strings.Fields(val), "")
		}
	}
	return ""
}
