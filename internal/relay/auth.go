package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"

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

// maxSignatures is the library's own limit on verified signatures, a
// second guard: dkimInput already leaves at most maxAligned signatures for
// it, however many the mail carries.
const maxSignatures = 5

// maxAligned is how many signatures aligned with the From domain are
// verified. Each one hashes the whole body (RFC 6376 section 3.7), and a
// real reply carries one or two: Gmail and Proton sign once, Microsoft 365
// and Google Workspace sometimes twice. A signature for any other domain
// can't make the mail an owner's, so it is not verified at all when a mail
// carries more than maxAligned signatures, also when it carries more than
// maxSignatures. A stranger then makes the relay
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
	raw, refused := dkimInput(raw, fromDomain)
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(raw), opts)
	if errors.Is(err, dkim.ErrTooManySignatures) {
		return nil, fmt.Errorf("dkim: more than %d signatures", maxSignatures)
	}
	if err != nil {
		return nil, fmt.Errorf("dkim: %w", err)
	}
	if len(vs) == 0 && len(refused) == 0 {
		return nil, fmt.Errorf("dkim: no signature")
	}
	seen := refused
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

// maxSignedFields is the most h= entries one DKIM-Signature may list.
// RFC 6376 sets no limit, but go-msgauth finds each entry by scanning the
// whole header, so the work grows with entries times fields. Signers list
// the fields they sign, a dozen or so, and those that over-sign (RFC 6376
// section 8.15) name each field twice. 64 is well above that. A signature
// that lists more is refused before it is verified.
const maxSignedFields = 64

// maxSignatureTags is the most tags one DKIM-Signature may carry. RFC 6376
// section 3.5 defines 14, and a verifier ignores tags it doesn't know.
const maxSignatureTags = 32

// dkimInput is what the verifier sees of raw. It drops each DKIM-Signature
// whose tag or h= list is past the bounds above, keeping its domain and the
// reason in refused. When more than maxAligned signatures are left, it keeps
// only the first maxAligned whose d= aligns with fromDomain, however many
// the mail carries, so a stranger's signatures are never all verified.
// Then it keeps only the header fields the kept signatures can pick: a
// signature takes the k-th field of a name it lists k times from the bottom
// (RFC 6376 section 5.4.2), so for each name the lowest fields, as many as
// one kept signature lists it, are all it can use. The fields kept are byte
// for byte the same and in the same order, and so is the body, so the kept
// signatures verify as before, and the verifier never sees more than about
// maxAligned * maxSignedFields fields.
func dkimInput(raw []byte, fromDomain string) (out []byte, refused []string) {
	n := headerLen(raw)
	head, body := raw[:n], raw[n:]
	// fields are the header's fields as [start, end) offsets into head, each
	// with its folded lines. The empty line that ends the header, if any, is
	// a field of its own with no name, and is always kept.
	var fields [][2]int
	for at := 0; at < len(head); {
		end := len(head)
		if i := bytes.IndexByte(head[at:], '\n'); i >= 0 {
			end = at + i + 1
		}
		if len(fields) > 0 && (head[at] == ' ' || head[at] == '\t') {
			fields[len(fields)-1][1] = end
		} else {
			fields = append(fields, [2]int{at, end})
		}
		at = end
	}
	isEnd := func(f [2]int) bool { return len(bytes.TrimRight(head[f[0]:f[1]], "\r\n")) == 0 }

	// The signatures, less those past the bounds.
	var sigs []int
	signed := map[int][]string{}
	for i, f := range fields {
		field := head[f[0]:f[1]]
		if isEnd(f) || !dkimField(field) {
			continue
		}
		_, v, _ := bytes.Cut(field, []byte(":"))
		tags := 0
		var h string
		for _, tag := range strings.Split(string(v), ";") {
			if strings.TrimSpace(tag) == "" {
				continue
			}
			tags++
			if k, val, ok := strings.Cut(tag, "="); ok && strings.TrimSpace(k) == "h" {
				h = val
			}
		}
		entries := strings.Count(h, ":") + 1
		why := ""
		switch {
		case tags > maxSignatureTags:
			why = " (too many tags)"
		case entries > maxSignedFields:
			why = " (too many signed fields)"
		}
		switch {
		case why != "" && len(refused) < maxSignatures:
			d := sigDomain(field)
			if len(d) > 64 {
				d = d[:64] + "..."
			}
			refused = append(refused, d+why)
		case why != "":
			// Named in the reason only up to maxSignatures times.
		default:
			sigs = append(sigs, i)
			signed[i] = strings.Split(h, ":")
		}
	}
	if len(sigs) > maxAligned {
		var kept []int
		for _, i := range sigs {
			if len(kept) < maxAligned && aligned(sigDomain(head[fields[i][0]:fields[i][1]]), fromDomain) {
				kept = append(kept, i)
			}
		}
		sigs = kept
	}

	// How many fields of each name one kept signature may pick.
	need := map[string]int{}
	for _, i := range sigs {
		count := map[string]int{}
		for _, k := range signed[i] {
			k = foldKey(strings.Join(strings.Fields(k), ""))
			count[k]++
			need[k] = max(need[k], count[k])
		}
	}
	keep := make([]bool, len(fields))
	for _, i := range sigs {
		keep[i] = true
	}
	taken := map[string]int{}
	for i := len(fields) - 1; i >= 0; i-- {
		f := fields[i]
		field := head[f[0]:f[1]]
		if isEnd(f) {
			keep[i] = true
			continue
		}
		if dkimField(field) {
			continue // kept above, or dropped
		}
		name, _, _ := bytes.Cut(field, []byte(":"))
		k := foldKey(strings.TrimSpace(string(name)))
		if taken[k] < need[k] {
			taken[k]++
			keep[i] = true
		}
	}
	out = make([]byte, 0, len(raw))
	for i, f := range fields {
		if keep[i] {
			out = append(out, head[f[0]:f[1]]...)
		}
	}
	return append(out, body...), refused
}

// foldKey maps s to a key that two strings share exactly when
// strings.EqualFold holds for them, as the library compares field names: each
// rune becomes the smallest rune of its simple case folding orbit.
func foldKey(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(s)
	}
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, s)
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
