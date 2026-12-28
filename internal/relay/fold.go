package relay

import (
	"strings"

	"golang.org/x/net/idna"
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
