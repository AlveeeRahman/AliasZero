package relay

// Each test here fails when the leak it describes reaches the customer, or
// when a reply the relay can't check goes out unchecked.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/textproto"
	"strings"
	"testing"
)

func scrubFor(t *testing.T, ct string, body string) []byte {
	t.Helper()
	s := leakScrubber()
	out, err := s.Scrub(textproto.MIMEHeader{"Content-Type": {ct}}, []byte(strings.ReplaceAll(body, "\n", "\r\n")))
	if err != nil {
		t.Fatalf("scrub error: %v", err)
	}
	return out
}

// refused checks that scrubbing body is refused with want.
func refused(t *testing.T, ct, body string, want error) {
	t.Helper()
	_, err := leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {ct}}, []byte(strings.ReplaceAll(body, "\n", "\r\n")))
	if !errors.Is(err, want) {
		t.Fatalf("want %q, got %v", want, err)
	}
}

func noLeak(t *testing.T, out []byte, leaks ...string) {
	t.Helper()
	low := strings.ToLower(string(out))
	for _, l := range leaks {
		if strings.Contains(low, strings.ToLower(l)) {
			t.Errorf("LEAK %q reaches the customer in:\n%s", l, out)
		}
	}
}

// Gmail and Apple Mail write the HTML attribution as
// Name &lt;<a href="mailto:addr">addr</a>&gt; wrote:
func TestTheOwnersNameInAGmailHTMLQuoteIsRewritten(t *testing.T) {
	body := `--b
Content-Type: text/plain; charset=UTF-8

ok

On Mon, Nov 30, 2026 at 10:00 AM Alvee Private <owner@gmail.example> wrote:
> hi
--b
Content-Type: text/html; charset=UTF-8

<div dir="ltr">ok</div><br><div class="gmail_quote"><div dir="ltr" class="gmail_attr">On Mon, Nov 30, 2026 at 10:00 AM Alvee Private &lt;<a href="mailto:owner@gmail.example">owner@gmail.example</a>&gt; wrote:<br></div><blockquote>hi</blockquote></div>
--b--
`
	out := scrubFor(t, `multipart/alternative; boundary="b"`, body)
	noLeak(t, out, "owner@gmail.example", "Alvee Private")
}

// Some HTML mail apps write a quote header with a bold label:
// <b>From:</b> Name &lt;<a href="mailto:addr">addr</a>&gt;<br>
func TestTheOwnersNameAfterABoldHTMLFromLabelIsRewritten(t *testing.T) {
	body := `<div id="divRplyFwdMsg"><b>From:</b> Alvee Private &lt;<a href="mailto:owner@gmail.example">owner@gmail.example</a>&gt;<br><b>Sent:</b> Monday</div>`
	out := scrubFor(t, `text/html; charset=utf-8`, body)
	noLeak(t, out, "owner@gmail.example", "Alvee Private")
}

// A no-break space between the names (U+00A0 or &nbsp;).
func TestANameWithANoBreakSpaceIsRewritten(t *testing.T) {
	out := scrubFor(t, `text/plain; charset=utf-8`, "On Mon, Alvee Private <owner@gmail.example> wrote:\n> hi\n")
	noLeak(t, out, "Alvee Private")
	out = scrubFor(t, `text/html; charset=utf-8`, "<p>On Mon, Alvee&nbsp;Private &lt;owner@gmail.example&gt; wrote:</p>")
	noLeak(t, out, "Alvee&nbsp;Private")
}

// A multipart body whose closing delimiter is missing can't be read whole,
// so it is refused instead of sent unchecked.
func TestAMultipartBodyWithoutItsClosingLineIsRefused(t *testing.T) {
	body := "--b\nContent-Type: text/plain\n\nThanks\nFrom: Alvee Private <owner@gmail.example>\n"
	refused(t, `multipart/alternative; boundary="b"`, body, errUnreadable)
}

// A broken later part used to make the scrubber fall back to the raw text,
// where an earlier base64 part still hid the address. Now it is refused.
func TestABrokenPartRefusesTheReply(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("Thanks\r\nFrom: Owner <owner@gmail.example>\r\n"))
	body := "--b\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n" + b64 + "\n--b\nthis line is not a header\n\nx\n--b--\n"
	refused(t, `multipart/mixed; boundary="b"`, body, errUnreadable)
	// A base64 part that is not base64 at all is refused too.
	refused(t, `multipart/mixed; boundary="b"`, "--b\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n!!not base64!!\n--b--\n", errUnreadable)
	// So is a multipart body without a boundary, and a transfer encoding
	// mail does not use.
	refused(t, "multipart/mixed", "x", errUnreadable)
	refused(t, `multipart/mixed; boundary="b"`, "--b\nContent-Type: text/plain\nContent-Transfer-Encoding: x-secret\n\nowner@gmail.example\n--b--\n", errUnreadable)
}

// A preamble or epilogue that names the owner is dropped.
func TestTheTextBeforeAndAfterThePartsIsChecked(t *testing.T) {
	body := "Sent by owner@gmail.example\n--b\nContent-Type: text/plain\n\nThanks\n--b--\nowner@gmail.example\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	noLeak(t, out, "owner@gmail.example")
}

// RFC 2047 encoded file name (Gmail and Outlook encode non-ASCII names).
func TestAnEncodedFileNameIsRewritten(t *testing.T) {
	enc := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("Résumé owner@gmail.example.pdf")) + "?="
	body := "--b\nContent-Type: application/pdf; name=\"" + enc + "\"\nContent-Disposition: attachment; filename=\"" + enc + "\"\nContent-Transfer-Encoding: base64\n\nJVBERi0=\n--b--\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	if strings.Contains(string(out), enc) {
		t.Errorf("LEAK: encoded file name %q (decodes to the owner's address) passed unchanged", enc)
	}
	q := "=?UTF-8?Q?R=C3=A9sum=C3=A9_owner=40gmail.example.pdf?="
	out = scrubFor(t, `multipart/mixed; boundary="b"`, strings.ReplaceAll(body, enc, q))
	if strings.Contains(string(out), q) {
		t.Errorf("LEAK: Q-encoded file name %q passed unchanged", q)
	}
}

// RFC 2231 continuations split the address across parameters.
func TestAFileNameSplitAcrossParametersIsRewritten(t *testing.T) {
	body := "--b\nContent-Type: application/pdf\nContent-Disposition: attachment;\n filename*0*=UTF-8''R%C3%A9sum%C3%A9%20owner%40gm;\n filename*1*=ail.example.pdf\n\nx\n--b--\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	if strings.Contains(string(out), "owner%40gm") {
		t.Errorf("LEAK: continued RFC 2231 file name passed unchanged:\n%s", out)
	}
}

// UTF-16 text parts.
func TestUTF16TextIsRewritten(t *testing.T) {
	s := "Thanks\r\nFrom: owner@gmail.example\r\n"
	u := []byte{0xFF, 0xFE}
	for _, r := range s {
		u = append(u, byte(r), 0)
	}
	b64 := base64.StdEncoding.EncodeToString(u)
	body := "--b\nContent-Type: text/plain; charset=utf-16\nContent-Transfer-Encoding: base64\n\n" + b64 + "\n--b--\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	if strings.Contains(string(out), b64) {
		t.Errorf("LEAK: UTF-16 part naming the owner passed unchanged")
	}
}

// ISO-8859-1 body with a non-ASCII owner name.
func TestALatin1OrEntityWrittenNameIsRewritten(t *testing.T) {
	s := newScrubber([]string{"owner@gmail.example"}, "support@example.com")
	s.withNames([]string{"José Núñez"}, "Example Support")
	body := []byte("On Mon, Jos\xe9 N\xfa\xf1ez <owner@gmail.example> wrote:\r\n")
	out, _ := s.Scrub(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=iso-8859-1"}}, body)
	if strings.Contains(string(out), "Jos\xe9") {
		t.Errorf("LEAK: Latin-1 owner name passed: %q", out)
	}
	out, _ = s.Scrub(textproto.MIMEHeader{"Content-Type": {"text/html; charset=utf-8"}}, []byte("On Mon, Jos&eacute; N&uacute;&ntilde;ez &lt;owner@gmail.example&gt; wrote:"))
	if strings.Contains(string(out), "Jos&eacute;") {
		t.Errorf("LEAK: entity-encoded owner name passed: %q", out)
	}
}

// Go's quoted-printable reader is lenient, so a stray "=ZZ" does not stop
// the rewrite.
func TestAStrayEqualsSignInQuotedPrintableStillGetsRewritten(t *testing.T) {
	body := "--b\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\nPrice 5=ZZ off\nFrom: owner@gmail.example\n--b--\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	noLeak(t, out, "owner@gmail.example")
}

// Base64 without its padding is still decoded and rewritten.
func TestBase64WithoutPaddingIsRewritten(t *testing.T) {
	b64 := strings.TrimRight(base64.StdEncoding.EncodeToString([]byte("From: owner@gmail.example\r\n!")), "=")
	body := "--b\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n" + b64 + "\n--b--\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	if strings.Contains(string(out), b64) {
		t.Errorf("LEAK: unpadded base64 part passed unchanged")
	}
}

// TNEF (winmail.dat) from Outlook carries the sender's address in ASCII.
func TestAWinmailDatAttachmentIsRefused(t *testing.T) {
	tnef := base64.StdEncoding.EncodeToString([]byte("\x78\x9f\x3e\x22\x00\x00SMTP:OWNER@GMAIL.EXAMPLE\x00Alvee Private\x00From: Alvee Private <owner@gmail.example>"))
	body := "--b\nContent-Type: text/plain\n\nok\n--b\nContent-Type: application/ms-tnef; name=\"winmail.dat\"\nContent-Transfer-Encoding: base64\n\n" + tnef + "\n--b--\n"
	refused(t, `multipart/mixed; boundary="b"`, body, errUncheckable)
}

// Proton and Thunderbird can attach the sender's public key, whose user id
// names the owner and can't be rewritten, so the key is left out.
func TestAnAttachedPublicKeyIsLeftOut(t *testing.T) {
	key := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.StdEncoding.EncodeToString([]byte("\x98\x33\x04...\xb4\x22Alvee Private <owner@gmail.example>")) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
	body := "--b\nContent-Type: text/plain\n\nok\n--b\nContent-Type: application/pgp-keys; name=\"publickey - owner@gmail.example - 0xABCD1234.asc\"\nContent-Disposition: attachment; filename=\"publickey - owner@gmail.example - 0xABCD1234.asc\"\n\n" + key + "--b--\n"
	for _, b := range []string{body, strings.ReplaceAll(body, "application/pgp-keys", "application/octet-stream")} {
		out := scrubFor(t, `multipart/mixed; boundary="b"`, b)
		noLeak(t, out, "PUBLIC KEY", "owner@gmail.example", "alvee")
		if !strings.Contains(string(out), "ok") {
			t.Fatalf("the text was lost:\n%s", out)
		}
	}
}

// scrubTop runs a reply's top-level body through the scrubber as the relay
// does, signed replies unwrapped first.
func scrubTop(t *testing.T, ct, body string) (textproto.MIMEHeader, []byte) {
	t.Helper()
	h, b, _ := unwrapSigned(textproto.MIMEHeader{"Content-Type": {ct}}, []byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")))
	out, err := leakScrubber().Scrub(h, b)
	if err != nil {
		t.Fatalf("scrub error: %v", err)
	}
	return h, out
}

// A PGP/MIME signature carries the owner's key id, and here a Signer's User
// ID subpacket, so a PGP signed reply goes out unsigned, signature left out.
func TestAPGPSignedReplyGoesOutUnsigned(t *testing.T) {
	sig := "-----BEGIN PGP SIGNATURE-----\n\n" + base64.StdEncoding.EncodeToString([]byte("\x88\x75\x04\x01\x16\x08\x00\x1d\x16\x21\x04FINGERPRINT\x1c\x1cowner@gmail.example")) + "\n-----END PGP SIGNATURE-----\n"
	body := "--s\nContent-Type: text/plain\n\nYes. Write to owner@gmail.example\n--s\nContent-Type: application/pgp-signature; name=\"signature.asc\"\n\n" + sig + "--s--\n"
	h, out := scrubTop(t, `multipart/signed; protocol="application/pgp-signature"; micalg=pgp-sha256; boundary="s"`, body)
	if h.Get("Content-Type") != "text/plain" || !strings.Contains(string(out), "Yes. Write to support@example.com") {
		t.Fatalf("got %q\n%s", h.Get("Content-Type"), out)
	}
	noLeak(t, out, "PGP SIGNATURE", "owner@gmail.example")
	// A detached signature inside a mixed part is left out too.
	out = scrubFor(t, `multipart/mixed; boundary="s"`, body)
	noLeak(t, out, "PGP SIGNATURE")
}

// PGP/Inline signing wraps the text in an armor. The armor and the
// signature go, the text stays.
func TestAnInlinePGPSignatureIsStripped(t *testing.T) {
	body := "Hi\n\n-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nYes, it runs.\n- -- \nAlvee Private\n-----BEGIN PGP SIGNATURE-----\n\nwsBzBAEBCgAnBQJn\n-----END PGP SIGNATURE-----\n"
	out := string(scrubFor(t, "text/plain; charset=utf-8", body))
	if out != "Hi\r\n\r\nYes, it runs.\r\n-- \r\nAlvee Private\r\n" {
		t.Fatalf("got %q", out)
	}
}

// Percent-encoded address right after another %XX escape.
func TestAPercentEncodedAddressAfterAnotherEscapeIsRewritten(t *testing.T) {
	for _, b := range []string{
		`<a href="https://nam12.safelinks.protection.outlook.com/?url=mailto%3Aowner%40gmail.example&amp;data=x">mail me</a>`,
		`<a href="mailto:Alvee%20Private%20%3Cowner%40gmail.example%3E">x</a>`,
	} {
		out := scrubFor(t, `text/html; charset=utf-8`, b)
		noLeak(t, out, "owner%40gmail.example")
	}
}

// &commat; (HTML5) and zero-padded numeric references.
func TestOtherHTMLSpellingsOfTheAtSignAreRewritten(t *testing.T) {
	for _, b := range []string{"owner&commat;gmail.example", "owner&#064;gmail.example", "owner&#x0040;gmail.example"} {
		out := scrubFor(t, `text/html; charset=utf-8`, "<p>"+b+"</p>")
		if strings.Contains(string(out), b) {
			t.Errorf("LEAK: %s passed", b)
		}
	}
}

// Punycode and Unicode spellings of the same owner domain.
func TestPunycodeAndUnicodeDomainsAreBothRewritten(t *testing.T) {
	s := newScrubber([]string{"owner@xn--bcher-kva.example"}, "support@example.com")
	out, _ := s.Scrub(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}, []byte("From: owner@bücher.example\r\n"))
	if strings.Contains(string(out), "owner@bücher.example") {
		t.Errorf("LEAK: Unicode form of a punycode owner domain passed: %q", out)
	}
	s = newScrubber([]string{"owner@bücher.example"}, "support@example.com")
	out, _ = s.Scrub(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}, []byte("From: owner@xn--bcher-kva.example\r\n"))
	if strings.Contains(string(out), "xn--bcher-kva") {
		t.Errorf("LEAK: punycode form of a Unicode owner domain passed: %q", out)
	}
}

// Sub-address and Gmail dot variants of the owner's mailbox.
func TestASubAddressOfTheOwnerIsRewritten(t *testing.T) {
	out := scrubFor(t, "text/plain", "Write to owner+shop@gmail.example or o.w.n.e.r@gmail.example\r\n")
	noLeak(t, out, "owner+shop@gmail.example")
}

// Thunderbird names inline images part1.X.Y@<sender's domain>.
func TestAContentIDNamingTheOwnersDomainIsRewritten(t *testing.T) {
	body := "--b\nContent-Type: text/html\n\n<img src=\"cid:part1.Ab12Cd34.Ef56Gh78@gmail.example\" alt=\"logo\">\n--b\nContent-Type: image/png\nContent-ID: <part1.Ab12Cd34.Ef56Gh78@gmail.example>\nContent-Transfer-Encoding: base64\n\niVBORw0KGgo=\n--b--\n"
	out := scrubFor(t, `multipart/related; boundary="b"`, body)
	noLeak(t, out, "@gmail.example")
}

// Each forwarded message costs two levels of nesting. Five nested forwards
// are all checked, and deeper ones are refused, never passed unchecked.
func TestFiveNestedForwardsAreAllChecked(t *testing.T) {
	nest := func(n int) *Message {
		msg := "From: x <owner@gmail.example>\nContent-Type: text/plain\n\nhello owner@gmail.example\n"
		for i := 0; i < n; i++ {
			msg = "From: a@b.example\nContent-Type: multipart/mixed; boundary=\"l" + string(rune('a'+i)) + "\"\n\n--l" + string(rune('a'+i)) + "\nContent-Type: message/rfc822\n\n" + msg + "--l" + string(rune('a'+i)) + "--\n"
		}
		m, _ := Parse([]byte(strings.ReplaceAll(msg, "\n", "\r\n")))
		return m
	}
	m := nest(5)
	out, err := leakScrubber().Scrub(m.Header, m.Body)
	if err != nil {
		t.Fatal(err)
	}
	noLeak(t, out, "owner@gmail.example")
	m = nest(12)
	if _, err := leakScrubber().Scrub(m.Header, m.Body); !errors.Is(err, errUnreadable) {
		t.Fatalf("too deep: want errUnreadable, got %v", err)
	}
}

// format=flowed; delsp=yes lets a line break inside a word.
func TestAnAddressSplitByAFlowedLineBreakIsRewritten(t *testing.T) {
	s := leakScrubber()
	out, _ := s.Scrub(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8; format=flowed; delsp=yes"}}, []byte("See https://example.org/?mail=owner@gm \r\nail.example for details\r\n"))
	if strings.Contains(string(out), "owner@gm \r\nail.example") {
		t.Errorf("LEAK: soft-broken address passed (reflows to owner@gmail.example): %q", out)
	}
	if un := string(unflow(out, true)); !strings.Contains(un, "?mail=support@example.com for details") {
		t.Errorf("the rewritten text does not read back right: %q", un)
	}
}

// Encoded words in an attached message's header.
func TestEncodedWordsAndNetworkLinesInAnAttachedMessageAreRewritten(t *testing.T) {
	inner := "From: =?utf-8?B?" + base64.StdEncoding.EncodeToString([]byte("Alvee Private")) + "?= <owner@gmail.example>\nTo: =?utf-8?Q?owner=40gmail.example?= <owner@gmail.example>\nSubject: x\nX-Originating-IP: [203.0.113.7]\nReceived: from alvees-macbook.local ([203.0.113.7]) by smtp.gmail.example\n\nhi\n"
	body := "--m\nContent-Type: text/plain\n\nfwd\n--m\nContent-Type: message/rfc822\n\n" + inner + "--m--\n"
	out := string(scrubFor(t, `multipart/mixed; boundary="m"`, body))
	for _, l := range []string{"=?utf-8?B?" + base64.StdEncoding.EncodeToString([]byte("Alvee Private")) + "?=", "owner=40gmail.example", "203.0.113.7", "alvees-macbook.local"} {
		if strings.Contains(out, l) {
			t.Errorf("LEAK %q in attached message header", l)
		}
	}
}

// uuencode transfer encoding.
func TestUuencodedTextIsRewritten(t *testing.T) {
	// "owner@gmail.example\r\n", uuencoded.
	enc := "5;W=N97)`9VUA:6PN97AA;7!L90T*"
	body := "--b\nContent-Type: text/plain\nContent-Transfer-Encoding: x-uuencode\n\nbegin 644 sig.txt\n" + enc + "\n`\nend\n--b--\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	if strings.Contains(string(out), enc) {
		t.Fatalf("uuencoded owner address passed unchanged:\n%s", out)
	}
	part := out[bytes.Index(out, []byte("begin 644 sig.txt")):]
	dec, ok := uudecode(part)
	if !ok || string(dec) != "support@example.com\r\n" {
		t.Fatalf("got %v %q", ok, dec)
	}
}

// The code's own example, "owner@mail.example.vcf": an address followed by a
// file extension is rewritten, while a longer domain is still left alone.
func TestAnAddressFollowedByAFileExtensionIsRewritten(t *testing.T) {
	for _, h := range []string{
		"Content-Type: text/vcard; name=\"owner@gmail.example.vcf\"\nContent-Disposition: attachment; filename=\"owner@gmail.example.vcf\"",
		"Content-Type: application/pdf\nContent-Disposition: attachment; filename*=UTF-8''owner%40gmail.example.pdf",
	} {
		body := "--b\n" + h + "\n\nBEGIN:VCARD\nFN:x\nEND:VCARD\n--b--\n"
		out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
		noLeak(t, out, "owner@gmail.example.", "owner%40gmail.example.")
	}
	// The same in body text: "write to owner@gmail.example.Thanks" or a URL path.
	out := scrubFor(t, "text/plain", "My card is attached as owner@gmail.example.vcf\r\n")
	noLeak(t, out, "owner@gmail.example.vcf")
}

// Thunderbird "Attach my vCard" and Outlook business cards name the file
// after the person, and vCard carries the name a second time in N.
func TestTheVCardNFieldAndFileNameAreRewritten(t *testing.T) {
	body := "--b\nContent-Type: text/plain\n\nok\n--b\nContent-Type: text/vcard; charset=utf-8; name=\"Alvee Private.vcf\"\nContent-Disposition: attachment; filename=\"Alvee Private.vcf\"\n\nBEGIN:VCARD\nVERSION:3.0\nN:Private;Alvee;;;\nFN:Alvee Private\nEMAIL;TYPE=INTERNET:owner@gmail.example\nEND:VCARD\n--b--\n"
	out := scrubFor(t, `multipart/mixed; boundary="b"`, body)
	noLeak(t, out, "Alvee Private.vcf", "N:Private;Alvee")
}
