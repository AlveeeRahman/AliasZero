package relay

import (
	"bytes"
	"net/textproto"
	"strings"
	"testing"
)

// The fuzz targets below run their seeds with every go test. To search for
// new inputs, run for example: go test ./internal/relay -run '^$' -fuzz FuzzParse -fuzztime 30s

func FuzzParse(f *testing.F) {
	f.Add([]byte("From: a@b.example\r\nSubject: hi\r\n\r\nbody\r\n"))
	f.Add([]byte("From: a@b.example\n\nbody"))
	f.Add([]byte("From: a@b.example\n\r\nbody"))
	f.Add([]byte("From: a@b.example\r\n broken\r\nX: \x00\r\n\r\n"))
	f.Add([]byte("no header at all"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		msg, err := Parse(raw)
		if err != nil {
			return
		}
		// The relayed body must be the tail of the input, so it starts where
		// the signed body starts and nothing is added or lost.
		if !bytes.HasSuffix(raw, msg.Body) {
			t.Fatalf("body is not the tail of the input")
		}
	})
}

func FuzzMessageIDs(f *testing.F) {
	f.Add("<a@b.example>")
	f.Add("<a@b.example> <c@d.example>")
	f.Add("<<>> <a b@c> <")
	f.Fuzz(func(t *testing.T, v string) {
		for _, id := range MessageIDs(v) {
			if len(id) <= 2 || id[0] != '<' || id[len(id)-1] != '>' || strings.ContainsAny(id, " \t") {
				t.Fatalf("bad id %q from %q", id, v)
			}
		}
	})
}

func FuzzScrub(f *testing.F) {
	f.Add("text/plain", "", []byte("write to bob@example.com please"))
	f.Add("text/html", "quoted-printable", []byte("<a href=3D\"mailto:bob%40example.com\">bob&#64;example.com</a>"))
	f.Add("multipart/alternative; boundary=x", "", []byte("--x\r\nContent-Type: text/plain\r\n\r\nbob@example.com\r\n--x--\r\n"))
	f.Add("text/plain", "base64", []byte("Ym9iQGV4YW1wbGUuY29t"))
	f.Add("message/rfc822", "", []byte("From: bob@example.com\r\n\r\nhi bob@example.com\r\n"))
	f.Add("text/plain; charset=utf-7", "", []byte("+ADw-bob+AEA-example.com+AD4-"))
	f.Add("text/plain; charset=utf-32le", "base64", []byte("YgAAAG8AAABiAAAAQAAAAA=="))
	f.Add("text/html; charset=windows-1252", "", []byte("b<span></span>ob&#x40;example&period;com <a href=\"mailto:%62ob%40example.com\">x</a>"))
	f.Add("multipart/mixed; boundary=x", "", []byte("--x\r\nContent-Type: text/plain; name*0*=windows-1252''bob%40; name*1*=example.com\r\n\r\nx\r\n--x--\r\n"))
	f.Fuzz(func(t *testing.T, ctype, cte string, body []byte) {
		s := newScrubber([]string{"bob@example.com"}, "support@x.dev")
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", ctype)
		if cte != "" {
			h.Set("Content-Transfer-Encoding", cte)
		}
		out, err := s.Scrub(h, body)
		if err != nil {
			return
		}
		// Documented: when nothing matches, the body comes back byte for byte.
		if !s.found && !bytes.Equal(out, body) {
			t.Fatalf("nothing matched but the body changed")
		}
	})
}
