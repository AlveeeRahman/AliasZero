package mimefix

import (
	"bytes"
	"errors"
)

// ErrLongHeader means a header line is longer than MaxLine and has no space
// or tab to fold it at, so it cannot be sent as it is.
var ErrLongHeader = errors.New("mimefix: a header line is longer than 998 characters and has no space to fold at")

// foldAt is where FoldHeader prefers to break a line, the 78 characters RFC
// 5322 section 2.1.1 recommends.
const foldAt = 78

// FoldHeader folds every top-level header line of raw, which must use CRLF
// line ends, that is longer than MaxLine (RFC 5322 section 2.1.1, RFC 5321
// section 4.5.3.1.6). A line is broken only before a space or tab, which is
// RFC 5322 folding, so the field reads the same once unfolded. A line with
// nowhere to fold gives ErrLongHeader. When no line is too long, raw itself
// is returned. Body lines are left to Fix.
func FoldHeader(raw []byte) ([]byte, error) {
	end := len(raw)
	if bytes.HasPrefix(raw, []byte("\r\n")) {
		return raw, nil
	}
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		end = i + 2
	}
	head := raw[:end]
	long := false
	for _, l := range bytes.Split(head, []byte("\r\n")) {
		if len(l) > MaxLine {
			long = true
			break
		}
	}
	if !long {
		return raw, nil
	}
	out := make([]byte, 0, len(raw)+len(raw)/40)
	for _, l := range bytes.SplitAfter(head, []byte("\r\n")) {
		line := bytes.TrimSuffix(l, []byte("\r\n"))
		if len(line) <= MaxLine {
			out = append(out, l...)
			continue
		}
		folded, ok := foldLine(line)
		if !ok {
			return nil, ErrLongHeader
		}
		out = append(out, folded...)
		out = append(out, l[len(line):]...)
	}
	return append(out, raw[end:]...), nil
}

// foldLine breaks l before spaces or tabs until no piece is longer than
// MaxLine. It breaks at the last space within foldAt characters, or else
// at the first one after. A piece is never only white space (RFC 5322
// section 3.2.2).
func foldLine(l []byte) ([]byte, bool) {
	var out []byte
	for len(l) > MaxLine {
		last := bytes.LastIndexFunc(l, func(r rune) bool { return r != ' ' && r != '\t' })
		cut, text := -1, false
		for i := 0; i <= MaxLine && i < last; i++ {
			if l[i] != ' ' && l[i] != '\t' {
				text = true
				continue
			}
			if !text {
				continue
			}
			if i <= foldAt || cut < 0 {
				cut = i
			}
			if i > foldAt {
				break
			}
		}
		if cut < 0 {
			return nil, false
		}
		out = append(out, l[:cut]...)
		out = append(out, "\r\n"...)
		l = l[cut:]
	}
	return append(out, l...), true
}
