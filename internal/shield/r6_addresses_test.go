package shield

import (
	"bytes"
	"encoding/base64"
	"net/textproto"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func addresses(t testing.TB, ct, cte, body string) (textproto.MIMEHeader, string, int) {
	t.Helper()
	h := textproto.MIMEHeader{"Content-Type": {ct}}
	if cte != "" {
		h.Set("Content-Transfer-Encoding", cte)
	}
	nh, nb, n, err := Addresses(h, []byte(body), startReply)
	if err != nil {
		t.Fatal(err)
	}
	return nh, string(nb), n
}

const janeStart = "mailto:reply+new.jane=customer.example=support@example.com"

func TestR6MailLinksKeepEveryOtherByte(t *testing.T) {
	for in, want := range map[string]string{
		// every way to write the attribute
		`<A class=x HREF='MAILTO:jane@customer.example' >J</A>`:                                  `<A class=x HREF="` + janeStart + `" >J</A>`,
		`<a href=mailto:jane@customer.example>J</a>`:                                             `<a href="` + janeStart + `">J</a>`,
		"<a\n href = \"\tmail&#116;o:jane&commat;customer.example\">J</a>":                       "<a\n href = \"" + janeStart + `">J</a>`,
		`<a title="a > b" href="mailto:jane%40customer.example?subject=Hi%20you">J</a>`:          `<a title="a > b" href="` + janeStart + `?subject=Hi%20you">J</a>`,
		`<area href="mailto:jane@customer.example"><form action="mailto:jane@customer.example">`: `<area href="` + janeStart + `"><form action="` + janeStart + `">`,
		// where Outlook and mail apps without scripts look
		`<!--[if mso]><a href="mailto:jane@customer.example">J</a><![endif]-->`: `<!--[if mso]><a href="` + janeStart + `">J</a><![endif]-->`,
		`<noscript><a href="mailto:jane@customer.example">J</a></noscript>`:     `<noscript><a href="` + janeStart + `">J</a></noscript>`,
		// two people can't be one start address, so the link loses its target
		`<a href="mailto:jane@customer.example,bob@customer.example">J</a>`: `<a href="">J</a>`,
		`<a href="mailto:?cc=jane@customer.example">J</a>`:                  `<a href="">J</a>`,
		// these stay byte for byte
		`<a href='mailto:support@example.com?subject=a+b'>us</a>`:                              "",
		`<a href="mailto:?subject=Look&body=this">share</a>`:                                   "",
		`<a href="https://a.example/?to=mailto:jane@customer.example">x</a>`:                   "",
		`<script>var a='<a href="mailto:jane@customer.example">'</script><p onclick=x()>&amp;`: "",
		`<!-- <a href="mailto:jane@customer.example"> -->`:                                     "",
		`<a href="mailto:jane@customer.example`:                                                "",
		`mailto:jane@customer.example &lt; jane@customer.example`:                              "",
	} {
		if want == "" {
			want = in
		}
		_, got, _ := addresses(t, "text/html; charset=utf-8", "", in)
		if got != want {
			t.Errorf("%s\ngot  %s\nwant %s", in, got, want)
		}
	}
	// Plain text and attached pages stay.
	for _, ct := range []string{"text/plain", "application/pdf"} {
		if _, got, n := addresses(t, ct, "", `<a href="mailto:jane@customer.example">`); n != 0 || strings.Contains(got, "reply+") {
			t.Errorf("%s changed: %s", ct, got)
		}
	}
}

func TestR6CalendarKeepsEveryOtherLine(t *testing.T) {
	in := "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nORGANIZER;CN=Jane:mailto:ja\r\n\tne@customer.example\r\n" +
		"DESCRIPTION;ALTREP=\"cid:x@y\":Write to mailto:jane@customer.example\\, or a very long line that is fold\r\n ed where nobody else would fold it\r\n" +
		"ATTACH:https://a.example/x\r\nX-NOTE:see mailto:jane@customer.example now\r\n" +
		"X-ALT-DESC;FMTTYPE=text/html:<a href=\"mailto:jane@customer.example\">J</a>\r\n" +
		"ATTENDEE;RSVP=TRUE:mailto:support@example.com\r\nATTENDEE;RSVP=TRUE:urn:uuid:1\r\n" +
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR"
	want := strings.NewReplacer("ORGANIZER;CN=Jane:mailto:ja\r\n\tne@customer.example", "ORGANIZER;CN=Jane:mailto:reply+tok123@example.com",
		`<a href="mailto:jane@customer.example">J</a>`, `<a href="mailto:reply+new.jane=customer.exa`+"\r\n "+`mple=support@example.com">J</a>`).Replace(in)
	for _, ct := range []string{"text/calendar; method=REQUEST", "application/ics", `application/octet-stream; name="a.ICS"`, "application/x-other", "text/plain"} {
		_, got, n := addresses(t, ct, "", in)
		if n != 2 || strings.ReplaceAll(got, "\r\n ", "") != strings.ReplaceAll(want, "\r\n ", "") || !strings.Contains(got, "is fold\r\n ed where") {
			t.Errorf("%s (%d)\n--- got\n%s\n--- want\n%s", ct, n, got, want)
		}
	}
	for _, nl := range []string{"\n", "\r"} {
		_, got, _ := addresses(t, "text/calendar", "", strings.ReplaceAll(in, "\r\n", nl))
		if strings.Contains(got, "\r\n") || !strings.Contains(got, "mailto:reply+tok123@example.com"+nl) {
			t.Errorf("line breaks %q: %q", nl, got)
		}
	}
	// An organizer nobody can read the same way twice goes, as in calendar.
	if _, got, n := addresses(t, "text/calendar", "", "BEGIN:VCALENDAR\r\nORGANIZER;CN=\"Jane:mailto:jane@customer.example\r\nEND:VCALENDAR\r\n"); n != 1 || strings.Contains(got, "ORGANIZER") {
		t.Errorf("%d %q", n, got)
	}
}

func TestR6AddressesKeepTheEncoding(t *testing.T) {
	link := `<a href="mailto:jane@customer.example">J</a>`
	h, got, _ := addresses(t, "text/html", "base64", base64.StdEncoding.EncodeToString([]byte(link)))
	if b, _ := decode("base64", []byte(got)); h.Get("Content-Transfer-Encoding") != "base64" || !strings.Contains(string(b), janeStart) {
		t.Errorf("base64: %v %s", h, b)
	}
	h, got, _ = addresses(t, "text/html", "Quoted-Printable", "<p>=C3=A9 =\r\n"+strings.ReplaceAll(link, "=", "=3D")+"</p>")
	if b, _ := decode("quoted-printable", []byte(got)); string(b) != "<p>é "+strings.Replace(link, "mailto:jane@customer.example", janeStart, 1)+"</p>" {
		t.Errorf("quoted-printable: %v %s", h, b)
	}
	// A line that grows past 998 bytes gets an encoding that allows it.
	h, got, _ = addresses(t, "text/html", "7bit", strings.Repeat("x", 960)+link)
	if h.Get("Content-Transfer-Encoding") != "quoted-printable" || longestLine([]byte(got)) > 78 {
		t.Errorf("long line: %v, %d", h, longestLine([]byte(got)))
	}
	u := []byte{0xFF, 0xFE}
	for _, c := range utf16.Encode([]rune("<p>é</p>" + link)) {
		u = append(u, byte(c), byte(c>>8))
	}
	_, got, n := addresses(t, "text/html; charset=utf-16", "", string(u))
	if s := toUTF8([]byte(got), "utf-16le", true); n != 1 || !strings.Contains(s, janeStart) || !strings.Contains(s, "<p>é</p>") {
		t.Errorf("utf-16 (%d): %q", n, s)
	}
}

func TestR6AddressesInSignedAndEncryptedMail(t *testing.T) {
	signed := func(inner string) string {
		return "pre\r\n--s\r\n" + inner + "\r\n--s\r\nContent-Type: application/pkcs7-signature\r\n\r\nMIIB\r\n--s--\r\nend"
	}
	const ct = `multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary=s`
	// Without an address in it the signature still fits.
	in := signed("Content-Type: text/html\r\n\r\n<a href=\"https://a.example\">x</a>")
	if h, got, n := addresses(t, ct, "", in); n != 0 || got != in || h.Get("Content-Type") != ct {
		t.Errorf("signed mail changed: %v %s", h, got)
	}
	h, got, n := addresses(t, ct, "", signed("Content-Type: text/html\r\nContent-Transfer-Encoding: 7bit\r\n\r\n<a href=\"mailto:jane@customer.example\">x</a>"))
	if n != 1 || h.Get("Content-Type") != "text/html" || got != `<a href="`+janeStart+`">x</a>` {
		t.Errorf("signed mail with a link: %v %s", h, got)
	}
	// The same as one part of a mail: only that part's header changes.
	_, got, _ = addresses(t, "multipart/mixed; boundary=o", "", "--o\r\nX-A: b\r\nContent-Type: "+ct+"\r\n\r\n"+signed("Content-Type: text/html\r\n\r\n<a href=\"mailto:jane@customer.example\">x</a>")+"\r\n--o\r\n\r\nlast\r\n--o--\r\n")
	if want := "--o\r\nX-A: b\r\nContent-Type: text/html\r\n\r\n<a href=\"" + janeStart + "\">x</a>\r\n--o\r\n\r\nlast\r\n--o--\r\n"; got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	enc := "--e\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--e\r\nContent-Type: text/html\r\n\r\n<a href=\"mailto:jane@customer.example\">\r\n--e--"
	if _, got, n := addresses(t, "multipart/encrypted; boundary=e", "", enc); n != 0 || got != enc {
		t.Error("encrypted mail changed")
	}
}

// Whatever comes in, the step returns, a second run finds nothing more to
// change, and a mail without an address in reach comes back byte for byte.
func FuzzAddresses(f *testing.F) {
	f.Add("text/html", "", `<a href="mailto:jane@customer.example">J</a><!--[if mso]><a href=mailto:a@b.example><![endif]-->`)
	f.Add("text/calendar", "", invite("ORGANIZER;CN=Jane;EMAIL=jane@customer.example:mailto:ja\r\n ne@customer.example", "ATTENDEE:mailto:bob@customer.example"))
	f.Add("multipart/mixed; boundary=b", "", "--b\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: text/html\r\n\r\n<a href=mailto:a@b.example>\r\n--b--")
	f.Add("multipart/signed; boundary=b", "", "--b\n\nx\n--b\n--b--")
	f.Add("text/html; charset=utf-16", "base64", "//48AGEA")
	f.Fuzz(func(t *testing.T, ct, cte, body string) {
		h := textproto.MIMEHeader{"Content-Type": {ct}, "Content-Transfer-Encoding": {cte}}
		h1, b1, n, err := Addresses(h, []byte(body), startReply)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 && !bytes.Equal(b1, []byte(body)) {
			t.Fatalf("changed without counting: %q to %q", body, b1)
		}
		if _, _, again, err := Addresses(h1, b1, startReply); err != nil || again != 0 {
			t.Fatalf("a second run changed %d more (%v): %q", again, err, b1)
		}
	})
}

// A mail built to cost far more time than its size is read in one pass.
func TestR6AddressesCostGrowsWithTheMail(t *testing.T) {
	deep := `<a href="mailto:jane@customer.example">x</a>`
	ct := "text/html"
	for range 19 {
		deep = "--b\r\nContent-Type: " + ct + "\r\n\r\n" + deep + "\r\n--b--"
		ct = "multipart/signed; boundary=b"
	}
	if _, _, n := addresses(t, ct, "", deep); n != 1 {
		t.Errorf("counted %d", n)
	}
	const mb = 1 << 20
	for name, in := range map[string][2]string{
		"quotes":     {"text/html", strings.Repeat(`<a href="`, mb/9)},
		"tags":       {"text/html", strings.Repeat("<", mb)},
		"attributes": {"text/html", "<a " + strings.Repeat("a=b ", mb/4) + ">"},
		"comments":   {"text/html", strings.Repeat("<!--[if", mb/7)},
		"folds":      {"text/calendar", "BEGIN:VCALENDAR" + strings.Repeat("\n ", mb/2)},
		"params":     {"text/calendar", "ORGANIZER" + strings.Repeat(";A=mailto:", mb/10)},
		"boundaries": {"multipart/mixed; boundary=b", strings.Repeat("--b\n", mb/4)},
	} {
		start := time.Now()
		addresses(t, in[0], "", in[1])
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: one megabyte took %s", name, d)
		}
	}
}
