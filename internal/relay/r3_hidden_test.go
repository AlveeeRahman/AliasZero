package relay

// Round 2 attacker findings on the owner's own reply: the owner's address
// written so that the bytes don't spell it but the customer's mail app shows
// it whole. Each test fails when the address reaches the customer.

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"net/textproto"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// shown is out as a reader shows it, built here on its own so the test does
// not trust the code it checks: invisible characters gone, compatibility
// forms folded (NFKC) and lower case.
func shown(out []byte) string {
	var b strings.Builder
	for _, r := range string(out) {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToLower(norm.NFKC.String(b.String()))
}

func noShownLeak(t *testing.T, out []byte, forms ...string) {
	t.Helper()
	s := shown(out)
	for _, f := range append([]string{"owner@gmail.example"}, forms...) {
		if strings.Contains(s, f) {
			t.Errorf("LEAK %q is shown to the customer in:\n%q", f, out)
		}
	}
}

// (a) format=flowed: a soft line break (a line that ends in a space, RFC
// 3676 section 4.2) inside the address. A flowed reader joins the lines.
func TestR3FlowedSoftBreakInsideTheAddress(t *testing.T) {
	for _, ct := range []string{"text/plain; charset=utf-8; format=flowed", "text/plain; charset=utf-8; format=flowed; delsp=yes"} {
		out := scrubFor(t, ct, "My own address is owner@gma \nil.example, write there.\n")
		if bytes.Contains(out, []byte("gma \r\nil.example")) || !bytes.Contains(out, []byte("support@example.com")) {
			t.Errorf("%s: LEAK, the split address reaches the customer:\n%q", ct, out)
		}
		// Quoted at depth 1, as a quoted earlier mail.
		out = scrubFor(t, ct, "> My own address is owner@gma \n> il.example, write there.\n")
		if bytes.Contains(out, []byte("il.example")) {
			t.Errorf("%s: LEAK in a quote:\n%q", ct, out)
		}
	}
}

// (b) plain text: zero-width space, soft hyphen, full-width @, full-width
// letters, a bidi override with the address written backwards.
func TestR3InvisibleAndCompatibilityFormsInText(t *testing.T) {
	cases := map[string]string{
		"zero width":       "owner\u200b@gmail.example",
		"soft hyphen":      "own\u00ader@gmail.example",
		"word joiner":      "owner@gmail\u2060.example",
		"fullwidth at":     "owner\uff20gmail.example",
		"fullwidth letter": "\uff4f\uff57\uff4e\uff45\uff52@gmail.example",
		"math letters":     "\U0001d428wner@gmail.example",
		"other domain":     "owner@gmail.exampl\u0435", // Cyrillic e: a different domain, must stay
		"rtl override":     "\u202eelpmaxe.liamg@renwo\u202c",
		"rtl to line end":  "\u202eelpmaxe.liamg@renwo",
		"tag chars":        "owner\U000e0041@gmail.example",
	}
	for name, form := range cases {
		for _, cte := range []string{"", "base64", "quoted-printable"} {
			raw := "Write to " + form + " please.\n"
			body := raw
			if cte != "" {
				body = string(encode(cte, nil, []byte(raw)))
			}
			h := textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}
			if cte != "" {
				h.Set("Content-Transfer-Encoding", cte)
			}
			out, err := leakScrubber().Scrub(h, []byte(body))
			if err != nil {
				t.Fatalf("%s/%s: %v", name, cte, err)
			}
			dec, _ := decode(cte, out)
			if name == "other domain" {
				if !bytes.Contains(dec, []byte("owner@gmail.exampl\u0435")) {
					t.Errorf("%s: another domain was rewritten: %q", name, dec)
				}
				continue
			}
			noShownLeak(t, dec, "elpmaxe.liamg@renwo")
			if !bytes.Contains(dec, []byte("support@example.com")) && !bytes.Contains(dec, []byte("moc.elpmaxe@troppus")) {
				t.Errorf("%s/%s: no support address in %q", name, cte, dec)
			}
		}
	}
}

// A reversed address is replaced reversed, so the customer reads the
// support address the right way round.
func TestR3ReversedReplacementReadsRightWayRound(t *testing.T) {
	out := scrubFor(t, "text/plain; charset=utf-8", "x \u202eelpmaxe.liamg@renwo\u202c y\n")
	if !bytes.Contains(out, []byte("\u202emoc.elpmaxe@troppus\u202c")) {
		t.Errorf("want the support address written backwards inside the override, got %q", out)
	}
}

// (c) HTML: entities that decode to invisible characters, a hidden element
// between the parts, <bdo dir="rtl"> with the address backwards, and a CSS
// escape in generated content.
func TestR3InvisibleAndHiddenFormsInHTML(t *testing.T) {
	cases := map[string]string{
		"shy entity":   `<p>own&shy;er@gmail.example</p>`,
		"zwsp numeric": `<p>owner&#8203;@gmail.example</p>`,
		"zwsp named":   `<p>owner&ZeroWidthSpace;@gmail.example</p>`,
		"hidden span":  `<p>owner<span style="display:none">zz</span>@gmail.example</p>`,
		"hidden attr":  `<p>owner<b hidden>zz</b>@gmail.example</p>`,
		"visibility":   `<p>owner<span style="color:red; visibility: hidden">zz</span>@gmail.example</p>`,
		"font size 0":  `<p>owner<span style="font-size:0px">zz</span>@gmail.example</p>`,
		"nested hide":  `<p>owner<div style="display:none"><div>a</div>b</div>@gmail.example</p>`,
		"bdo":          `<p><bdo dir="rtl">elpmaxe.liamg@renwo</bdo></p>`,
		"bdo upper":    `<p><BDO DIR=RTL>elpmaxe.liamg@renwo</BDO></p>`,
		"css override": `<p><span style="unicode-bidi:bidi-override; direction:rtl">elpmaxe.liamg@renwo</span></p>`,
		"css content":  `<style>.x::after{content:"owner\40 gmail.example"}</style><p class="x">d</p>`,
		"fullwidth at": `<p>owner&#xff20;gmail.example</p>`,
	}
	for name, html := range cases {
		out := scrubFor(t, "text/html; charset=utf-8", html+"\n")
		view := newHTMLView(out, true, false).text
		tagless := regexp.MustCompile(`(?is)<[^>]*display:\s*none[^>]*>.*?</[a-z]+>|<[^>]*hidden[^>]*>.*?</[a-z]+>|<[^>]*font-size:0px[^>]*>.*?</[a-z]+>|<[^>]+>`).ReplaceAll(out, nil)
		cssDecoded := strings.ReplaceAll(string(out), `\40 `, "@")
		for _, v := range [][]byte{out, view, tagless, []byte(cssDecoded)} {
			s := shown(v)
			if strings.Contains(s, "owner@gmail.example") || strings.Contains(s, "elpmaxe.liamg@renwo") {
				t.Errorf("%s: LEAK shown to the customer:\n%s", name, out)
				break
			}
		}
	}
}

// Text that only looks like an address because the owner typed it so, such
// as "owner @ gmail.example" or "owner at gmail dot example", is the owner's
// own choice and goes out as written. Text with invisible characters that
// does not hide the address goes out byte for byte.
func TestR3TypedFormsAndOtherTextAreLeftAlone(t *testing.T) {
	for _, body := range []string{
		"Write to owner @ gmail.example.\n",
		"Write to owner at gmail dot example.\n",
		"Caf\u00e9 \u200b soft\u00adhyphen \uff21\uff22 \u202eabc\u202c ok.\n",
		"<p>own&shy;ership of <span style=\"display:none\">x</span> gmail.example</p>\n",
	} {
		ct := "text/plain; charset=utf-8"
		if strings.HasPrefix(body, "<") {
			ct = "text/html; charset=utf-8"
		}
		in := strings.ReplaceAll(body, "\n", "\r\n")
		out := scrubFor(t, ct, body)
		if string(out) != in {
			t.Errorf("changed:\n in %q\nout %q", in, out)
		}
	}
}

// The Subject and a file name are read the same way.
func TestR3InvisibleFormsInTheSubject(t *testing.T) {
	s := leakScrubber()
	h := s.Header(textproto.MIMEHeader{"Subject": {"=?utf-8?b?" + b64("Re: owner\u200b@gmail.example") + "?="}})
	if strings.Contains(shown([]byte(decodeWords(h.Get("Subject")))), "owner@gmail.example") {
		t.Errorf("LEAK in Subject: %q", h.Get("Subject"))
	}
}

func b64(s string) string { return strings.TrimSpace(string(encode("base64", nil, []byte(s)))) }

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for n, c := range files {
		w, err := z.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(c))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func flatePDF(content string) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write([]byte(content))
	_ = w.Close()
	return []byte(fmt.Sprintf("%%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n4 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%%%EOF\n", z.Len(), z.Bytes()))
}

// (d) An attachment the owner adds that holds the address: a text file in a
// zip, a PDF whose compressed page text prints it, a Word file whose body
// text holds it split over runs. The relay can't rewrite such files without
// breaking them, so the reply is refused, the owner is told which file, and
// nothing reaches the customer.
func TestR3AttachmentTextNamingTheOwnerIsRefused(t *testing.T) {
	cases := []struct {
		name, ct string
		file     []byte
	}{
		{"log.zip", "application/zip", zipOf(t, map[string]string{"log.txt": strings.Repeat("noise ", 50) + "From: Owner <owner@gmail.example>\n"})},
		{"nested.zip", "application/zip", zipOf(t, map[string]string{"inner.zip": string(zipOf(t, map[string]string{"a.txt": "owner@gmail.example"}))})},
		{"utf16.zip", "application/zip", zipOf(t, map[string]string{"a.txt": "o\x00w\x00n\x00e\x00r\x00@\x00g\x00m\x00a\x00i\x00l\x00.\x00e\x00x\x00a\x00m\x00p\x00l\x00e\x00"})},
		{"earlier-mail.pdf", "application/pdf", flatePDF("BT /F1 11 Tf 40 760 Td (From: Owner <owner@gmail.example>) Tj ET")},
		{"split.pdf", "application/pdf", flatePDF("BT /F1 11 Tf 40 760 Td [(owner@gm) -20 (ail.example)] TJ ET")},
		{"escaped.pdf", "application/pdf", flatePDF(`BT (owner\100gmail.example) Tj ET`)},
		{"hex.pdf", "application/pdf", flatePDF(`BT <6f776e657240676d61696c2e6578616d706c65> Tj ET`)},
		{"plain-escaped.pdf", "application/pdf", []byte("%PDF-1.4\n1 0 obj\n<< /Author (owner\\100gmail.example) >>\nendobj\n%%EOF\n")},
		{"name-label.pdf", "application/pdf", flatePDF("BT (On Monday Alvee Private wrote:) Tj ET")},
		{"plan.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
			zipOf(t, map[string]string{"word/document.xml": `<w:document><w:body><w:p><w:r><w:t>owner@gm</w:t></w:r><w:r><w:t>ail.example</w:t></w:r></w:p></w:body></w:document>`})},
		{"zw.zip", "application/zip", zipOf(t, map[string]string{"a.txt": "owner\u200b@gmail.example"})},
	}
	for _, c := range cases {
		_, err := leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {`multipart/mixed; boundary="b"`}},
			[]byte(strings.ReplaceAll(attachmentReply(c.file, c.ct, c.name), "\n", "\r\n")))
		if !errors.Is(err, errFileNamesOwner) {
			t.Errorf("%s: want the reply refused for the file, got %v", c.name, err)
			continue
		}
		if !strings.Contains(err.Error(), c.name) {
			t.Errorf("%s: the notice does not name the file: %v", c.name, err)
		}
	}
}

// Files that only mention the owner's name, or hold other addresses, go out
// unchanged.
func TestR3AttachmentWithoutTheAddressGoesOut(t *testing.T) {
	for _, f := range [][]byte{
		zipOf(t, map[string]string{"log.txt": "jane@customer.example wrote to Alvee Private", "word/document.xml": "<w:t>Alvee Private</w:t>"}),
		flatePDF("BT (Prepared by Alvee Private for jane@customer.example) Tj ET"),
	} {
		out := scrubFor(t, `multipart/mixed; boundary="b"`, attachmentReply(f, "application/octet-stream", "file.bin"))
		if !bytes.Contains(out, []byte(b64(string(f))[:60])) {
			t.Error("the file was changed or refused")
		}
	}
}

// A zip that inflates to far more than the mail holds is read only up to a
// bound, so a reply can't make the relay unpack gigabytes.
func TestR3AttachmentReadIsBounded(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, _ := z.Create("big.txt")
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	for range 64 {
		_, _ = w.Write(chunk)
	}
	_, _ = w.Write([]byte("owner@gmail.example"))
	_ = z.Close()
	s := leakScrubber()
	n := 0
	s.readHook = func(k int) { n += k }
	_ = s.fileNamesOwner(buf.Bytes())
	if n > maxFileText+(1<<20) {
		t.Errorf("read %d bytes from one attachment, want at most about %d", n, maxFileText)
	}
}
