package relay

import (
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// Addresses are compared in one form everywhere: the local part with only
// the ASCII letters A to Z folded to a to z, and the domain in its IDNA
// A-label form after UTS 46 mapping (RFC 5890 section 2.3.2.4, Unicode
// TR #46 section 4). strings.EqualFold and strings.ToLower use Unicode
// folding instead, which maps U+017F LONG S to s and U+212A KELVIN SIGN to
// k, so "\u017fupport@" would reach support@ and a Kelvin spelling of an
// owner's local part would count as the owner. RFC 5321 section 2.4 leaves
// the local part's case to the receiving host, and no mail host folds
// anything beyond ASCII there.

// asciiLower lowers the ASCII letters of s and leaves every other byte.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// domainKey is a domain as it is compared. A name the IDNA Lookup profile
// refuses is compared as written, ASCII letters folded.
func domainKey(d string) string {
	if a, err := idna.Lookup.ToASCII(d); err == nil && a != "" {
		return asciiLower(a)
	}
	return asciiLower(d)
}

// addrKey is an address as it is compared.
func addrKey(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return asciiLower(addr)
	}
	return asciiLower(addr[:at]) + "@" + domainKey(addr[at+1:])
}

// sameAddr reports whether a and b name the same mailbox.
func sameAddr(a, b string) bool { return addrKey(a) == addrKey(b) }

// lowerAddr is addr as it is stored: ASCII letters folded, nothing else.
func lowerAddr(addr string) string { return asciiLower(addr) }

// looseKey is addr after compatibility caseless folding (Unicode chapter
// 3.13, D146, approximated with NFKC and full lower-casing). Two addresses
// with the same looseKey read alike: fullwidth letters, a Kelvin sign for
// k, a long s for s. It is never used to route mail, only to refuse an
// address that reads as one of the owner's.
func looseKey(addr string) string {
	return addrKey(norm.NFKC.String(strings.ToLower(norm.NFKC.String(addr))))
}

// privateLookAlike reports whether addr is one of the owner's private
// mailboxes, or reads like one. A sub-address of one ("owner+tag@", RFC
// 5233 with the usual "+" separator) is delivered to the same mailbox, so it
// counts too.
func (r *Relay) privateLookAlike(addr string) bool {
	k, lk := addrKey(addr), looseKey(addr)
	for _, p := range r.privateAddresses() {
		if sameMailbox(k, addrKey(p)) || sameMailbox(lk, looseKey(p)) {
			return true
		}
	}
	return false
}

// sameMailbox reports whether the compared addresses a and owner reach one
// mailbox: equal, or a is a sub-address of owner.
func sameMailbox(a, owner string) bool {
	if a == owner {
		return true
	}
	ai, oi := strings.LastIndexByte(a, '@'), strings.LastIndexByte(owner, '@')
	if ai <= 0 || oi <= 0 || a[ai:] != owner[oi:] {
		return false
	}
	return strings.HasPrefix(a[:ai], owner[:oi]+"+")
}
