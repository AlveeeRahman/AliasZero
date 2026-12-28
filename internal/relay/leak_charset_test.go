package relay

// Each test here fails when the owner's address or name reaches the
// customer in a charset or HTML form the customer's mail app decodes.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html"
	"mime"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/text/encoding/charmap"
)

// shownHTML is HTML as a mail app shows it: tags out, entities and percent
// escapes decoded. It is written independently of htmlView.
func shownHTML(b []byte) string {
	noTags := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(string(b), "")
	var out []string
	for _, v := range []string{string(b), noTags} {
		v = html.UnescapeString(v)
		if u, err := url.PathUnescape(v); err == nil {
			v = u
		}
		out = append(out, strings.ToLower(v))
	}
	return strings.Join(out, "\n")
}

// A Subject in windows-1252 encoded words: Go's WordDecoder alone can't read
// it, so the address went to the customer as written.
func TestAWindows1252SubjectIsScrubbed(t *testing.T) {
	s := leakScrubber()
	for _, subj := range []string{
		"=?windows-1252?Q?Re:_Help_=96_write_to_owner=40gmail.example?=",
		"=?iso-8859-2?Q?Re:_owner=40gmail.example?=",
		"=?koi8-r?B?" + base64.StdEncoding.EncodeToString([]byte("Re: owner@gmail.example")) + "?=",
		"=?utf-7?Q?Re:_owner+AEA-gmail.example?=",
		"=?x-nobody-knows?Q?Re:_owner=40gmail.example?=",
	} {
		h := s.Header(textproto.MIMEHeader{"Subject": {subj}})
		dec, err := wordDecoder.DecodeHeader(h.Get("Subject"))
		if err != nil {
			dec = h.Get("Subject")
		}
		if strings.Contains(strings.ToLower(dec), "owner@gmail.example") || strings.Contains(strings.ToLower(h.Get("Subject")), "owner=40gmail") {
			t.Errorf("LEAK in Subject %q: %q (%q)", subj, h.Get("Subject"), dec)
		}
		if !strings.Contains(dec, "support@example.com") {
			t.Errorf("Subject %q not rewritten: %q", subj, dec)
		}
	}
}

// A text part in UTF-7 hides "<owner@...>" as "+ADw-owner+AEA-...+AD4-".
func TestAUTF7BodyIsScrubbed(t *testing.T) {
	body := "Hi Jane, the replacement ships today.\n\nOn Mon, Alvee Private +ADw-owner+AEA-gmail.example+AD4- wrote:\n+AD4- Hi\n"
	out := scrubFor(t, "text/plain; charset=utf-7", body)
	dec, ok := utf7Decode(out)
	if !ok {
		t.Fatalf("scrubbed UTF-7 does not decode: %q", out)
	}
	noLeak(t, dec, "owner@gmail.example", "Alvee Private")
	if !bytes.Contains(dec, []byte("support@example.com")) || !bytes.Contains(dec, []byte("ships today")) {
		t.Fatalf("scrubbed text: %q", dec)
	}
}

func TestUTF7MatchesRFC2152(t *testing.T) {
	for enc, want := range map[string]string{
		"Hi Mom -+Jjo--!":       "Hi Mom -\u263a-!",
		"+ZeVnLIqe-":            "\u65e5\u672c\u8a9e",
		"A+ImIDkQ.":             "A\u2262\u0391.",
		"1 +- 1 = 2":            "1 + 1 = 2",
		"+AG8-wner+AEA-x.test": "owner@x.test",
	} {
		got, ok := utf7Decode([]byte(enc))
		if !ok || string(got) != want {
			t.Errorf("decode %q = %q %v, want %q", enc, got, ok, want)
		}
		back, ok := utf7Decode(utf7Encode([]byte(want)))
		if !ok || string(back) != want {
			t.Errorf("round trip %q = %q", want, back)
		}
	}
	if _, ok := utf7Decode([]byte("caf\xe9")); ok {
		t.Error("8-bit byte accepted as UTF-7")
	}
}

// An inline text part in UTF-32LE.
func TestAUTF32BodyIsScrubbed(t *testing.T) {
	text := "Hi Jane, the label is attached.\r\n\r\nAlvee Private <owner@gmail.example> wrote:\r\n"
	var raw []byte
	for _, r := range text {
		raw = append(raw, byte(r), byte(r>>8), byte(r>>16), byte(r>>24))
	}
	body := "--m3\nContent-Type: text/plain; charset=utf-8\n\nHi Jane, see the note.\n--m3\nContent-Type: text/plain; charset=utf-32le\nContent-Transfer-Encoding: base64\nContent-Disposition: inline\n\n" +
		base64.StdEncoding.EncodeToString(raw) + "\n--m3--\n"
	out := scrubFor(t, `multipart/mixed; boundary="m3"`, body)
	if leaked(out, `multipart/mixed; boundary="m3"`) {
		t.Fatalf("LEAK in UTF-32 part:\n%s", out)
	}
	if !strings.Contains(string(flatten(textproto.MIMEHeader{"Content-Type": {`multipart/mixed; boundary="m3"`}}, out, 0)), "support@example.com") {
		t.Fatalf("UTF-32 part not rewritten:\n%s", out)
	}
}

// A text part in an EBCDIC code page: no ASCII byte spells the address.
func TestAnEBCDICBodyIsScrubbed(t *testing.T) {
	raw, _ := charmap.CodePage037.NewEncoder().Bytes([]byte("write to owner@gmail.example\n"))
	out := scrubFor(t, "text/plain; charset=IBM037", string(raw))
	dec, _ := charmap.CodePage037.NewDecoder().Bytes(out)
	noLeak(t, dec, "owner@gmail.example")
	if !bytes.Contains(dec, []byte("support@example.com")) {
		t.Fatalf("EBCDIC part not rewritten: %q", dec)
	}
}

// A charset nobody here knows can't be checked, so the reply is refused.
func TestAnUnknownCharsetIsRefused(t *testing.T) {
	refused(t, "text/plain; charset=x-made-up", "hello\n", errUnreadable)
}

// windows-1252 text keeps its bytes when nothing in it names the owner, and
// a known 8-bit charset other than Latin-1 is read and written back.
func TestKnownCharsetsRoundTrip(t *testing.T) {
	raw, _ := charmap.ISO8859_2.NewEncoder().Bytes([]byte("Dzi\u0119kuj\u0119, owner@gmail.example\n"))
	out := scrubFor(t, "text/plain; charset=iso-8859-2", string(raw))
	dec, _ := charmap.ISO8859_2.NewDecoder().Bytes(out)
	if string(dec) != "Dzi\u0119kuj\u0119, support@example.com\r\n" {
		t.Fatalf("iso-8859-2: %q", dec)
	}
	clean, _ := charmap.ISO8859_2.NewEncoder().Bytes([]byte("Dzi\u0119kuj\u0119\n"))
	if got := scrubFor(t, "text/plain; charset=iso-8859-2", string(clean)); !bytes.Equal(got, bytes.ReplaceAll(clean, []byte("\n"), []byte("\r\n"))) {
		t.Fatalf("clean text changed: %q", got)
	}
}

// File names in windows-1252 encoded words and in RFC 2231 parameters.
func TestWindows1252FileNamesAreScrubbed(t *testing.T) {
	for _, ct := range []string{
		`text/plain; charset=utf-8; name="=?windows-1252?Q?Label_=96_owner=40gmail.example.txt?="`,
		`text/plain; charset=utf-8; name*=windows-1252''Label%20%96%20owner%40gmail.example.txt`,
		`text/plain; charset=utf-8; name*0*=windows-1252''Label%20%96%20own; name*1*=er%40gmail.example.txt`,
		`text/plain; charset=utf-8; name*=x-nobody''owner%40gmail.example.txt`,
	} {
		body := "--m4\nContent-Type: text/plain; charset=utf-8\n\nHi Jane, the label is attached.\n--m4\nContent-Type: " + ct + "\nContent-Disposition: attachment; " + strings.SplitN(ct, "; ", 3)[2] + "\n\nlabel 123\n--m4--\n"
		body = strings.Replace(body, "attachment; name", "attachment; filename", 1)
		body = strings.Replace(body, "; name*1*", "; filename*1*", 1)
		out := scrubFor(t, `multipart/mixed; boundary="m4"`, body)
		for _, line := range strings.Split(string(out), "\r\n") {
			if !strings.HasPrefix(line, "Content-") {
				continue
			}
			k, v, _ := strings.Cut(line, ": ")
			_, params, err := mime.ParseMediaType(v)
			if err != nil {
				t.Fatalf("%s: %v in %q", k, err, v)
			}
			for _, p := range params {
				if d := strings.ToLower(decodeWords(p)); strings.Contains(d, "owner@gmail.example") {
					t.Errorf("LEAK in %s from %q: %q", k, ct, line)
				}
			}
			if strings.Contains(strings.ToLower(v), "owner%40gmail") || strings.Contains(strings.ToLower(v), "owner=40gmail") {
				t.Errorf("LEAK in raw %s from %q: %q", k, ct, line)
			}
		}
	}
}

// HTML forms a mail app shows as the address.
func TestHTMLHiddenAddressFormsAreScrubbed(t *testing.T) {
	body := `<p>Hi Jane, shipped.</p>
<p>1 &#111;wner@gmail.example</p>
<p>2 owner<span></span>@gmail.example</p>
<p>3 owner@<wbr>gmail.example</p>
<p>4 owner&#x40;gmail&#x2e;example</p>
<p>5 <a href="mailto:%6F%77ner%40gmail.example">write</a></p>
<p>6 owner&commat;gmail.example</p>
<p>7 owner&#0000064;gmail.example</p>
<p>8 owner@gmail&period;example</p>
<p>9 <b>owner</b>@gmail.example and own<!-- x -->er@gmail.example</p>
<p>10 Alv&#101;e Private &lt;<a href="mailto:owner@gmail.example">owner@gmail.example</a>&gt; wrote:</p>
`
	out := scrubFor(t, "text/html; charset=utf-8", body)
	shown := shownHTML(out)
	for _, l := range []string{"owner@gmail.example", "alvee private"} {
		if strings.Contains(shown, l) {
			t.Errorf("LEAK %q in shown HTML:\n%s", l, out)
		}
	}
	if !strings.Contains(string(out), "Hi Jane, shipped.") || strings.Count(shown, "support@example.com") < 9 {
		t.Fatalf("scrubbed HTML:\n%s", out)
	}
	// The markup stays whole: every tag that was there is still there.
	if strings.Count(string(out), "<b>") != 1 || strings.Count(string(out), "</b>") != 1 || strings.Count(string(out), "<span></span>") != 1 {
		t.Fatalf("tags lost:\n%s", out)
	}
}

// HTML that doesn't name the owner keeps every byte, entities and all.
func TestCleanHTMLWithEntitiesIsUnchanged(t *testing.T) {
	body := "<p>caf&eacute; &amp; 50%25 off, mail <a href=\"mailto:jane%40customer.example\">jane&#64;customer.example</a><wbr></p>\n"
	out := scrubFor(t, "text/html; charset=utf-8", body)
	if string(out) != strings.ReplaceAll(body, "\n", "\r\n") {
		t.Fatalf("clean HTML changed:\n%q\n%q", body, out)
	}
}

// A signed HTML part that hides the address is refused, since it can't be
// changed.
func TestASignedHTMLPartWithAHiddenAddressIsRefused(t *testing.T) {
	body := "--s\nContent-Type: text/html; charset=utf-8\n\n<p>owner&#x40;gmail.example</p>\n--s\nContent-Type: application/pkcs7-signature\nContent-Transfer-Encoding: base64\n\nAAAA\n--s--\n"
	_, err := leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {`multipart/signed; protocol="application/pkcs7-signature"; boundary="s"`}}, []byte(strings.ReplaceAll(body, "\n", "\r\n")))
	if !errors.Is(err, errSignedLeak) {
		t.Fatalf("want %v, got %v", errSignedLeak, err)
	}
}

// The lab's owner replies, end to end: each names the owner in a form only
// the customer's mail app decodes.
func TestTheLabOwnerRepliesDoNotLeakEndToEnd(t *testing.T) {
	head := func(token, ct string) string {
		return "From: Owner Name <owner@gmail.example>\nTo: reply+" + token + "@example.com\nDate: Mon, 30 Nov 2026 08:00:00 +0000\nIn-Reply-To: <c1@customer.example>\nMIME-Version: 1.0\nMessage-ID: <lab@mail.gmail.example>\nContent-Type: " + ct + "\n"
	}
	cases := map[string]func(token string) string{
		"subject-1252": func(token string) string {
			return head(token, "text/plain; charset=utf-8") + "Subject: =?windows-1252?Q?Re:_Help_=96_write_to_owner=40gmail.example?=\n\nHi Jane, the replacement ships today.\n"
		},
		"utf-7": func(token string) string {
			return head(token, "text/plain; charset=utf-7") + "Subject: Re: Help\n\nHi Jane.\n\nOn Mon, Owner Name +ADw-owner+AEA-gmail.example+AD4- wrote:\n+AD4- Hi\n"
		},
		"filename-1252": func(token string) string {
			return head(token, `multipart/mixed; boundary="m4"`) + "Subject: Re: Help\n\n--m4\nContent-Type: text/plain; charset=utf-8\n\nHi Jane.\n--m4\nContent-Type: text/plain; charset=utf-8; name=\"=?windows-1252?Q?Label_=96_owner=40gmail.example.txt?=\"\nContent-Disposition: attachment; filename=\"=?windows-1252?Q?Label_=96_owner=40gmail.example.txt?=\"\n\nlabel 123\n--m4--\n"
		},
		"html": func(token string) string {
			return head(token, "text/html; charset=utf-8") + "Subject: Re: Help\n\n<p>1 &#111;wner@gmail.example</p><p>2 owner<span></span>@gmail.example</p><p>3 owner@<wbr>gmail.example</p><p>4 owner&#x40;gmail&#x2e;example</p><p>5 <a href=\"mailto:%6F%77ner%40gmail.example\">write</a></p><p>8 owner@gmail&period;example</p>\n"
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			token := f.forward(t)
			if _, err := f.reply(t, token, f.sign(t, crlf(mk(token)))); err != nil {
				t.Fatal(err)
			}
			raw := f.sender.out[len(f.sender.out)-1].raw
			m := header(t, raw)
			dec, _ := wordDecoder.DecodeHeader(m.Header.Get("Subject"))
			all := strings.ToLower(dec + "\n" + string(flatten(textproto.MIMEHeader(m.Header), m.Body, 0)) + "\n" + shownHTML(m.Body))
			if u, ok := utf7Decode(m.Body); ok {
				all += strings.ToLower(string(u))
			}
			if strings.Contains(all, "owner@gmail.example") || strings.Contains(all, "owner name") {
				t.Fatalf("LEAK reaches the customer:\n%s", raw)
			}
		})
	}
}
