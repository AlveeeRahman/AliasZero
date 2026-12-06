package relay

import (
	"encoding/base64"
	"errors"
	"net/textproto"
	"strings"
	"testing"
)

// The owner's mail app writes the owner's own name into quote lines. The
// address there is rewritten, so the name must go too.
func TestTheOwnersNameInAQuoteLineBecomesTheSupportName(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	body := "Just checking in.\n\nOn Mon, 30 Nov 2026, Owner Name <owner@gmail.example> wrote:\n> Yes, it runs."
	if _, err := f.reply(t, token, f.sign(t, outlookReply(token, body, "7bit"))); err != nil {
		t.Fatal(err)
	}
	out := string(sentBody(f))
	if strings.Contains(out, "Owner Name") {
		t.Fatalf("owner name reached the customer:\n%s", out)
	}
	if !strings.Contains(out, "On Mon, 30 Nov 2026, Example Support <support@example.com> wrote:") {
		t.Fatalf("quote line not rewritten:\n%s", out)
	}
}

// ALIASZERO_OWNER_NAMES covers names the reply's own From does not carry,
// in the forms Gmail, Apple Mail and Outlook use.
func TestOwnerNamesFromTheSettingAreRewritten(t *testing.T) {
	f := newFixture(t)
	f.relay.cfg.OwnerNames = []string{"Alvee Private"}
	token := f.forward(t)
	body := "Sure.\n\nOn Mon, 30 Nov 2026 at 10:00, Alvee  Private <owner@gmail.example> wrote:\n> a\n\nAlvee Private wrote:\n> b\n\nFrom: Alvee Private\nSent: Monday\n> c\n\nThanks, Alvee Private"
	if _, err := f.reply(t, token, f.sign(t, outlookReply(token, body, "quoted-printable"))); err != nil {
		t.Fatal(err)
	}
	raw := sentBody(f)
	dec, _ := decode("quoted-printable", raw)
	out := string(dec)
	for _, want := range []string{"10:00, Example Support <support@example.com> wrote:", "Example Support wrote:", "From: Example Support\r\nSent:"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// A name the owner typed outside a quote line goes out as written.
	if !strings.Contains(out, "Thanks, Alvee Private") {
		t.Errorf("typed signature changed:\n%s", out)
	}
	if n := strings.Count(out, "Alvee"); n != 1 {
		t.Errorf("owner name left %d times, want only the typed signature:\n%s", n, out)
	}
}

func leakScrubber() *scrubber {
	s := newScrubber([]string{"reply+abcdefghijklmnopqrst@example.com", "owner@gmail.example"}, "support@example.com")
	s.signedOnly([]string{"owner@gmail.example"})
	s.withNames([]string{"Alvee Private"}, "Example Support")
	return s
}

// leaked looks for the owner's address or name anywhere in out, decoded.
func leaked(out []byte, ct string) bool {
	flat := strings.ToLower(string(flatten(textproto.MIMEHeader{"Content-Type": {ct}}, out, 0)))
	return strings.Contains(flat, "owner@gmail.example") || strings.Contains(flat, "alvee")
}

func TestHiddenCopiesOfTheOwnerAreRewritten(t *testing.T) {
	b64 := func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
	}
	cases := []struct{ name, ct, body string }{
		{"vCard attachment", `multipart/mixed; boundary="m"`,
			"--m\nContent-Type: text/plain\n\nThanks\n--m\nContent-Type: text/vcard; name=card.vcf\nContent-Disposition: attachment\n\nBEGIN:VCARD\nFN:Alvee Private\nEMAIL:owner@gmail.example\nEND:VCARD\n--m--\n"},
		{"vCard folded across lines", `multipart/mixed; boundary="m"`,
			"--m\nContent-Type: text/x-vcard\nContent-Transfer-Encoding: base64\n\n" + b64("BEGIN:VCARD\nEMAIL;TYPE=INTERNET:owner@gm\n ail.example\nEND:VCARD\n") + "\n--m--\n"},
		{"calendar reply", `multipart/mixed; boundary="m"`,
			"--m\nContent-Type: text/plain\n\nok\n--m\nContent-Type: text/calendar; method=REPLY\n\nBEGIN:VCALENDAR\nATTENDEE;PARTSTAT=ACCEPTED;CN=\"Alvee Private\":mailto:owner@gmail.example\nEND:VCALENDAR\n--m--\n"},
		{"calendar as a file", `multipart/mixed; boundary="m"`,
			"--m\nContent-Type: application/octet-stream; name=invite.ics\nContent-Transfer-Encoding: base64\n\n" + b64("BEGIN:VCALENDAR\nORGANIZER;CN=Alvee Private:mailto:owner@gmail.example\nEND:VCALENDAR\n") + "\n--m--\n"},
		{"attached email, base64", `multipart/mixed; boundary="m"`,
			"--m\nContent-Type: text/plain\n\nfwd\n--m\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n" + b64("From: Alvee Private <owner@gmail.example>\nSubject: x\n\nhi from owner@gmail.example\n") + "\n--m--\n"},
		{"attached .eml file", `multipart/mixed; boundary="m"`,
			"--m\nContent-Type: application/octet-stream; name=old.eml\nContent-Transfer-Encoding: base64\n\n" + b64("From: Alvee Private\n <owner@gmail.example>\nSubject: x\n\nhi\n") + "\n--m--\n"},
		{"address in an attachment's file name", `multipart/mixed; boundary="m"`,
			"--m\nContent-Type: text/plain; name=\"notes from owner@gmail.example (copy).txt\"\n\nnotes\n--m--\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := leakScrubber()
			out, err := s.Scrub(textproto.MIMEHeader{"Content-Type": {c.ct}}, []byte(strings.ReplaceAll(c.body, "\n", "\r\n")))
			if err != nil {
				t.Fatal(err)
			}
			if leaked(out, c.ct) {
				t.Fatalf("owner still in output:\n%s", out)
			}
			if !strings.Contains(string(flatten(textproto.MIMEHeader{"Content-Type": {c.ct}}, out, 0)), "support@example.com") {
				t.Fatalf("support address missing:\n%s", out)
			}
		})
	}
}

// A signed part cannot be changed, so a leak anywhere inside it, also in a
// base64 part, refuses the reply.
func TestASignedPartWithAHiddenLeakIsRefused(t *testing.T) {
	inner := base64.StdEncoding.EncodeToString([]byte("Thanks\r\n-- \r\nowner@gmail.example\r\n"))
	body := "--s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + inner + "\r\n--s\r\nContent-Type: application/pkcs7-signature\r\n\r\nx\r\n--s--\r\n"
	_, err := leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {`multipart/signed; protocol="application/pkcs7-signature"; boundary="s"`}}, []byte(body))
	if !errors.Is(err, errSignedLeak) {
		t.Fatalf("want errSignedLeak, got %v", err)
	}
	opaque := base64.StdEncoding.EncodeToString([]byte("\x30\x80 signed text from owner@gmail.example"))
	_, err = leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {`application/pkcs7-mime; smime-type=signed-data; name=smime.p7m`}, "Content-Transfer-Encoding": {"base64"}}, []byte(opaque))
	if !errors.Is(err, errSignedLeak) {
		t.Fatalf("opaque S/MIME signing: want errSignedLeak, got %v", err)
	}
}

// A normal signed reply quotes the forward, whose address is the
// conversation's reply address. That is not the owner's address, so the
// reply goes out unchanged, and the whole reply's own From does not count.
func TestASignedReplyQuotingOnlyTheReplyAddressGoesOut(t *testing.T) {
	body := "--s\r\nContent-Type: text/plain\r\n\r\nYes.\r\n\r\nOn Mon, Jane via Support <reply+abcdefghijklmnopqrst@example.com> wrote:\r\n> hi\r\n--s\r\nContent-Type: application/pkcs7-signature\r\n\r\nx\r\n--s--\r\n"
	h := textproto.MIMEHeader{
		"From":         {"Alvee Private <owner@gmail.example>"},
		"Content-Type": {`multipart/signed; protocol="application/pkcs7-signature"; boundary="s"`},
	}
	out, err := leakScrubber().Scrub(h, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != body {
		t.Fatal("a signed body was changed")
	}
}

// An S/MIME signature carries the signer's certificate, and the certificate
// names the owner's address. The error says so, so the owner knows to send
// it unsigned.
func TestAnSMIMECertificateNamingTheOwnerIsRefused(t *testing.T) {
	cert := base64.StdEncoding.EncodeToString([]byte("\x30\x82\x01\x00 rfc822Name owner@gmail.example"))
	body := "--s\r\nContent-Type: text/plain\r\n\r\nYes.\r\n--s\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n" + cert + "\r\n--s--\r\n"
	_, err := leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {`multipart/signed; protocol="application/pkcs7-signature"; boundary="s"`}}, []byte(body))
	if !errors.Is(err, errSignedCert) {
		t.Fatalf("want errSignedCert, got %v", err)
	}
}

func TestFold75KeepsLinesShort(t *testing.T) {
	long := "ATTENDEE;CN=Example Support:mailto:" + strings.Repeat("x", 120) + "@example.com\r\n"
	out := fold75([]byte(long))
	for _, l := range strings.Split(strings.TrimSuffix(string(out), "\r\n"), "\r\n") {
		if len(l) > 75 {
			t.Fatalf("line of %d octets: %q", len(l), l)
		}
	}
	if string(unfold(out)) != long {
		t.Fatalf("fold and unfold do not round trip:\n%q", out)
	}
}
