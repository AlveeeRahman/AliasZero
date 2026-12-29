package mailhost

import (
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// idnaNames reads A-labels the IDNA2008 way: UTS 46 nontransitional
// processing with the registration checks of RFC 5891 section 4 (no
// mapping, STD3 letters, digits and hyphens, the Bidi rule of RFC 5893 and
// the joiner rules of RFC 5892). Nontransitional keeps ß, ς and the zero
// width joiners as they are, so xn--fa-hia is faß, its own name, the name
// Stalwart stores and the name current browsers and mail apps resolve.
var idnaNames = idna.New(idna.ValidateForRegistration(), idna.Transitional(false))

// oneScript reports whether a U-label follows UTS 39 section 5.2's
// "highly restrictive" rule: its letters are all in one script, apart from
// characters every script shares (digits, the hyphen) and combining marks,
// or they are Latin with Han and Hiragana and Katakana (Japanese), with Han
// and Bopomofo (Chinese), or with Han and Hangul (Korean). So a Latin name
// with one Cyrillic or Greek letter in it, the usual look-alike, is
// refused, while a name wholly in one script is taken: a real Cyrillic,
// Greek or Arabic domain is one script.
func oneScript(label string) bool {
	seen := map[string]bool{}
	for _, r := range label {
		if s := scriptOf(r); s != "" && s != "Common" && s != "Inherited" {
			seen[s] = true
		}
	}
	if len(seen) <= 1 {
		return true
	}
	for _, allowed := range [][]string{
		{"Latin", "Han", "Hiragana", "Katakana"},
		{"Latin", "Han", "Bopomofo"},
		{"Latin", "Han", "Hangul"},
	} {
		in := 0
		for _, s := range allowed {
			if seen[s] {
				in++
			}
		}
		if in == len(seen) {
			return true
		}
	}
	return false
}

// scriptOf names the Unicode script of r (its Script property, UAX 24).
func scriptOf(r rune) string {
	for name, t := range unicode.Scripts {
		if unicode.Is(t, r) {
			return name
		}
	}
	return ""
}

// latinLookAlike maps letters of other scripts to the Latin letter they
// can't be told apart from in mail apps and browsers. Each is a
// cross-script entry of Unicode's confusables.txt (UTS 39 section 4) whose
// prototype is one ASCII letter, for the lower case letters IDNA allows.
// ß maps to ss, the deviation that IDNA2003 and UTS 46 transitional
// processing apply, so faß and fass count as one name too.
var latinLookAlike = map[rune]string{
	// Cyrillic
	'а': "a", 'с': "c", 'ԁ': "d", 'е': "e", 'һ': "h", 'і': "i", 'ј': "j", 'ӏ': "l",
	'о': "o", 'р': "p", 'ԛ': "q", 'ѕ': "s", 'ѵ': "v", 'ԝ': "w", 'х': "x", 'у': "y", 'ү': "y",
	// Greek
	'α': "a", 'ϲ': "c", 'ι': "i", 'ϳ': "j", 'ο': "o", 'ρ': "p", 'υ': "u", 'ν': "v", 'χ': "x", 'γ': "y",
	// Armenian
	'ց': "g", 'հ': "h", 'ո': "n", 'օ': "o", 'զ': "q", 'ս': "u",
	// Latin deviation
	'ß': "ss",
}

// skeleton is a name with every look-alike letter replaced by the Latin
// letter it looks like. It returns ok false when the name can't be read.
// changed reports whether any letter was replaced.
func skeleton(name string) (sk string, changed, ok bool) {
	u, err := idnaNames.ToUnicode(name)
	if err != nil {
		return "", false, false
	}
	var b strings.Builder
	for _, r := range u {
		if m, hit := latinLookAlike[r]; hit {
			b.WriteString(m)
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), changed, true
}

// lookAlikeOf returns a test that reports whether name is not plain but
// reads as another, different name: written in look-alike letters (UTS 39
// whole-script confusables, such as Cyrillic "аррӏе" for "apple") or with ß
// for ss. A name whose letters all stand for themselves is never a
// look-alike, so the owner of the plain name can always claim it.
func lookAlikeOf(name string) func(other string) bool {
	a, changed, ok := skeleton(name)
	if !ok || !changed {
		return func(string) bool { return false }
	}
	return func(other string) bool {
		if other == name {
			return false
		}
		b, _, ok := skeleton(other)
		return ok && a == b
	}
}
