package relay

import "testing"

// The header ends at the first line that is empty once its CR is trimmed, as
// the header reader and the DKIM check see it, so the relayed body is the
// body the signature covers.
func TestTheHeaderEndsWhereTheSignatureSaysItDoes(t *testing.T) {
	for name, raw := range map[string]string{
		"CRLF":     "From: a@x\r\nTo: b@x\r\n\r\nbody\r\n",
		"LF":       "From: a@x\nTo: b@x\n\nbody\n",
		"LF CR LF": "From: a@x\nTo: b@x\n\r\nbody\r\n\r\nlater\r\n",
		"CRLF LF":  "From: a@x\r\nTo: b@x\r\n\nbody\n",
	} {
		m, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := string(m.Body); got[:4] != "body" {
			t.Fatalf("%s: body starts %q", name, got)
		}
		if m.Header.Get("To") != "b@x" || m.Incomplete {
			t.Fatalf("%s: header %v incomplete=%v", name, m.Header, m.Incomplete)
		}
	}
}
