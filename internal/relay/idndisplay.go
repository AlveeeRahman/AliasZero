package relay

import (
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// displayAddress is addr as the owner sees it on a forward: its domain as
// displayDomain shows it. The local part stays as it is.
func displayAddress(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return addr
	}
	return addr[:i+1] + displayDomain(addr[i+1:])
}

// displayDomain shows a domain the way browsers show host names (UTS 39
// section 5.2, and the IDN display policies of Chromium and Firefox based
// on it): in Unicode when each label is written in one script, or in one of
// the script mixes UTS 39 calls highly restrictive (Latin with Han and the
// Japanese kana, with Han and Bopomofo, or with Han and Hangul), and in its
// ASCII form (A-label, RFC 5890) otherwise. A label written all in Cyrillic
// or Greek letters that look like Latin ones, under a top-level domain not
// of that script, is shown in ASCII too, since it reads as a Latin name.
// The domain is first mapped as UTS 46 does for a lookup, so a fullwidth
// letter shows as the ASCII letter it stands for.
func displayDomain(d string) string {
	if isASCII(d) {
		return d
	}
	a, err := idna.Lookup.ToASCII(d)
	if err != nil {
		// Not a valid name: its punycode form at least shows each letter
		// for what it is.
		if p, err := idna.Punycode.ToASCII(d); err == nil {
			return p
		}
		return d
	}
	u, err := idna.Display.ToUnicode(a)
	if err != nil {
		return a
	}
	labels := strings.Split(u, ".")
	tld := labelScript(labels[len(labels)-1])
	for _, l := range labels {
		if isASCII(l) {
			continue
		}
		s := labelScript(l)
		if s == nil || ((s == unicode.Cyrillic || s == unicode.Greek) && s != tld && looksLatin(l, s)) {
			return a
		}
	}
	return u
}

// scripts are the scripts a label's letters are looked up in. A letter of
// any other script makes the label show in ASCII.
var scripts = []*unicode.RangeTable{
	unicode.Latin, unicode.Cyrillic, unicode.Greek, unicode.Han, unicode.Hiragana, unicode.Katakana,
	unicode.Hangul, unicode.Bopomofo, unicode.Arabic, unicode.Hebrew, unicode.Armenian, unicode.Georgian,
	unicode.Thai, unicode.Lao, unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati,
	unicode.Oriya, unicode.Tamil, unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala,
	unicode.Khmer, unicode.Myanmar, unicode.Ethiopic, unicode.Tibetan, unicode.Thaana,
}

// labelScript is the one script of a label's letters, or nil when it has
// letters of more than one script and the mix is not one UTS 39 allows as
// highly restrictive. Digits, the hyphen and other characters of the
// Common and Inherited scripts count for none. An allowed mix returns
// unicode.Han, which no rule below treats as Latin.
func labelScript(l string) *unicode.RangeTable {
	var seen []*unicode.RangeTable
	for _, r := range l {
		if unicode.Is(unicode.Common, r) || unicode.Is(unicode.Inherited, r) {
			continue
		}
		var s *unicode.RangeTable
		for _, t := range scripts {
			if unicode.Is(t, r) {
				s = t
				break
			}
		}
		if s == nil {
			return nil
		}
		if !containsTable(seen, s) {
			seen = append(seen, s)
		}
	}
	switch {
	case len(seen) == 0:
		return unicode.Latin // digits and hyphens only
	case len(seen) == 1:
		return seen[0]
	}
	// UTS 39 section 5.2, highly restrictive: Latin + Han + Hiragana +
	// Katakana, Latin + Han + Bopomofo, Latin + Han + Hangul.
	for _, set := range [][]*unicode.RangeTable{
		{unicode.Latin, unicode.Han, unicode.Hiragana, unicode.Katakana},
		{unicode.Latin, unicode.Han, unicode.Bopomofo},
		{unicode.Latin, unicode.Han, unicode.Hangul},
	} {
		if subset(seen, set) {
			return unicode.Han
		}
	}
	return nil
}

func containsTable(ts []*unicode.RangeTable, t *unicode.RangeTable) bool {
	for _, x := range ts {
		if x == t {
			return true
		}
	}
	return false
}

func subset(a, b []*unicode.RangeTable) bool {
	for _, x := range a {
		if !containsTable(b, x) {
			return false
		}
	}
	return true
}

// Lower-case Cyrillic and Greek letters that look like Latin letters, as in
// the whole-script confusable checks of Chromium's IDN spoof checker and
// the confusables data of UTS 39 (confusables.txt).
const (
	cyrillicLatin = "аϲсԁеһіјӏорԛѕԝхуүъьҽпгѵѡ"
	greekLatin    = "αβικνορτυχϲ"
)

// looksLatin reports whether every letter of l, a label of script s, is
// one that looks like a Latin letter. Digits and hyphens don't count.
func looksLatin(l string, s *unicode.RangeTable) bool {
	set := cyrillicLatin
	if s == unicode.Greek {
		set = greekLatin
	}
	letters := 0
	for _, r := range strings.ToLower(l) {
		if !unicode.IsLetter(r) {
			continue
		}
		letters++
		if !strings.ContainsRune(set, r) {
			return false
		}
	}
	return letters > 0
}
