package relay

import (
	"net/mail"
	"strings"
)

// maxListHeader is the longest List-* value passed on. Real ones are a
// few hundred characters.
const maxListHeader = 2000

// listHeaders returns the List-Id, List-Unsubscribe and List-Unsubscribe-
// Post headers of a customer's mail that the forward may keep, so a
// newsletter sent to a support address keeps its unsubscribe button.
//
// Each one is passed on only when a valid DKIM signature aligned with the
// From domain covers it and it appears once, so no one can add an
// unsubscribe link to someone else's mail. List-Unsubscribe keeps only its
// https links: a mailto link would be answered from the owner's own
// mailbox and give the owner's address away. List-Unsubscribe-Post, the
// one-click form of RFC 8058, needs an https link to go with it.
func (r *Relay) listHeaders(msg *Message, raw []byte, from *mail.Address) [][2]string {
	h := msg.Header
	if len(h.Values("List-Id")) == 0 && len(h.Values("List-Unsubscribe")) == 0 {
		return nil
	}
	_, domain, ok := strings.Cut(from.Address, "@")
	if !ok {
		return nil
	}
	v, err := verifyOwner(raw, strings.ToLower(domain), r.cfg.LookupTXT)
	if err != nil {
		return nil
	}
	one := func(name string) (string, bool) {
		vals := h.Values(name)
		if len(vals) != 1 || !signs(v.HeaderKeys, name) {
			return "", false
		}
		val := strings.TrimSpace(vals[0])
		if val == "" || len(val) > maxListHeader || strings.ContainsAny(val, "\r\n") {
			return "", false
		}
		return val, true
	}
	var out [][2]string
	if id, ok := one("List-Id"); ok {
		out = append(out, [2]string{"List-Id", id})
	}
	if unsub, ok := one("List-Unsubscribe"); ok {
		if links := httpsLinks(unsub); links != "" {
			out = append(out, [2]string{"List-Unsubscribe", links})
			if post, ok := one("List-Unsubscribe-Post"); ok && strings.EqualFold(post, "List-Unsubscribe=One-Click") {
				out = append(out, [2]string{"List-Unsubscribe-Post", "List-Unsubscribe=One-Click"})
			}
		}
	}
	return out
}

// badURLRune is a character a kept link may not hold: a space, a quote, an
// angle bracket or any control character.
func badURLRune(r rune) bool {
	return r <= ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '<' || r == '>' || r == '"'
}

// httpsLinks keeps the <https:...> entries of a List-Unsubscribe value
// (RFC 2369: a comma separated list of URLs in angle brackets).
func httpsLinks(v string) string {
	var keep []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "<") || !strings.HasSuffix(part, ">") {
			continue
		}
		u := part[1 : len(part)-1]
		// A link longer than maxWord could not be folded under the 998
		// character line limit.
		if len(u) > len("https://") && len(u) <= maxWord && strings.EqualFold(u[:len("https://")], "https://") && !strings.ContainsFunc(u, badURLRune) {
			keep = append(keep, "<"+u+">")
		}
	}
	return strings.Join(keep, ", ")
}
