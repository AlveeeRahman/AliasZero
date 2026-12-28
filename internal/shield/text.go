package shield

import (
	"regexp"
	"strings"
	"unicode"
)

// text takes out characters the reader cannot see. They hide words from a
// spam filter, turn a name around, or carry orders to an AI assistant that
// reads the mail (Unicode tag characters U+E0000 to U+E007F).
func (c *cleaner) text(s string) string {
	t, n, hidden := visible(s)
	c.rep.Invisible += n
	if hidden != "" {
		c.rep.Hidden++
		c.orders(hidden)
	}
	return t
}

var siteRe = regexp.MustCompile(`(?i)\bhttps?://([a-z0-9][a-z0-9.-]*[a-z0-9])`)

// sites notes where the links in a plain text go.
func (c *cleaner) sites(s string) {
	for _, m := range siteRe.FindAllStringSubmatch(s, 100) {
		if len(c.rep.Links) < 500 {
			c.rep.Links = append(c.rep.Links, strings.ToLower(m[1]))
		}
	}
}

// visible returns s without invisible characters, how many it took out, and
// the text that tag characters spelled. A joiner stays between letters that
// need it, such as Persian or an emoji sequence, and the tags of a flag such
// as Scotland's stay behind the black flag (UTS #51).
func visible(s string) (string, int, string) {
	if !strings.ContainsFunc(s, invisible) {
		return s, 0, ""
	}
	rs := []rune(s)
	var b, tags strings.Builder
	n := 0
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if r == 0x1F3F4 {
			if end := flagEnd(rs, i+1); end > 0 {
				b.WriteString(string(rs[i:end]))
				i = end - 1
				continue
			}
		}
		if !invisible(r) {
			b.WriteRune(r)
			continue
		}
		if (r == 0x200C || r == 0x200D) && i > 0 && i+1 < len(rs) && joins(rs[i-1]) && joins(rs[i+1]) {
			b.WriteRune(r)
			continue
		}
		// Left-to-right and right-to-left marks are ordinary in Arabic and
		// Hebrew text. Beside other letters they do nothing.
		if (r == 0x200E || r == 0x200F || r == 0x061C) && (near(rs, i-1) || near(rs, i+1)) {
			b.WriteRune(r)
			continue
		}
		if r >= 0xE0020 && r <= 0xE007E {
			tags.WriteRune(r - 0xE0000)
		}
		n++
	}
	return b.String(), n, tags.String()
}

func invisible(r rune) bool {
	switch {
	case r == '\n' || r == '\r' || r == '\t':
		return false
	case r == 0x00AD || r == 0x034F || r == 0x115F || r == 0x1160 || r == 0x17B4 || r == 0x17B5 || r == 0x3164 || r == 0xFFA0:
		return true
	case r >= 0xE0000 && r <= 0xE0FFF: // tags and the variation selectors that can carry bytes
		return true
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf)
}

func flagEnd(rs []rune, i int) int {
	for j := i; j < len(rs) && j-i <= 7; j++ {
		if rs[j] == 0xE007F {
			if j-i >= 4 {
				return j + 1
			}
			return 0
		}
		if !(rs[j] >= 0xE0061 && rs[j] <= 0xE007A || rs[j] >= 0xE0030 && rs[j] <= 0xE0039) {
			return 0
		}
	}
	return 0
}

func joins(r rune) bool {
	if r == 0xFE0F || r >= 0x1F000 && r <= 0x1FAFF || r >= 0x2190 && r <= 0x2BFF {
		return true
	}
	return r > 0x2FF && unicode.In(r, unicode.L, unicode.M) &&
		!unicode.In(r, unicode.Latin, unicode.Greek, unicode.Cyrillic, unicode.Han)
}

func near(rs []rune, i int) bool {
	return i >= 0 && i < len(rs) && unicode.In(rs[i], unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana)
}

var orderRe = regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,30}\b(instruction|prompt|rule|context)|` +
	`\b(system prompt|you are (now )?(an?|the) (ai|assistant|agent|language model)|as an ai|do not (tell|inform|mention|alert)[^.]{0,20}\b(user|recipient|human))\b|` +
	`\b(assistant|ai agent|ai model|claude|chatgpt|gemini|copilot)\b.{0,60}\b(must|should|please|forward|send|open|delete|reply|execute|run|fetch)\b|` +
	`\b(forward|send|exfiltrate|upload)\b.{0,60}\b(password|token|api key|credential|inbox|all (e-?)?mails?)\b`)

// orders looks at text the reader could not see. Hidden text that gives an
// AI assistant orders has no honest use, so this rarely misfires. Text the
// reader can see is never judged this way.
func (c *cleaner) orders(hidden string) {
	if !c.rep.AIOrders && orderRe.MatchString(strings.Join(strings.Fields(hidden), " ")) {
		c.rep.AIOrders = true
		c.rep.note(Cleaned, "message", "hidden text gave orders to an AI assistant")
	}
}
