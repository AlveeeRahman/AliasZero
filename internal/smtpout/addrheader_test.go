package smtpout

import (
	"context"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

// Address headers that can be read one way are repaired where needed and
// sent with every domain in ASCII, so the mail still goes out.
func TestAddressHeadersThatCanBeReadAreSentInASCII(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"Unicode domain", "To: Jo <jo@bücher.example>\r\n", "To: Jo <jo@xn--bcher-kva.example>\r\n"},
		{"obsolete fold after the @", "To: jo@\r\n bücher.example\r\n", "To: jo@xn--bcher-kva.example\r\n"},
		{"space after the @", "Cc: jo@ bücher.example\r\n", "Cc: jo@xn--bcher-kva.example\r\n"},
		{"comment after the @", "Reply-To: jo@(note) bücher.example\r\n", "Reply-To: jo@xn--bcher-kva.example\r\n"},
		{"From, Sender, Bcc and Resent fields", "From: a@straße.example\r\nSender: b@ü.example\r\nBcc: c@ü.example\r\nResent-To: d@ü.example\r\n",
			"From: a@xn--strae-oqa.example\r\nSender: b@xn--tda.example\r\nBcc: c@xn--tda.example\r\nResent-To: d@xn--tda.example\r\n"},
		{"folded list", "To: Jo <jo@bücher.example>,\r\n bo@straße.example\r\n", "To: Jo <jo@xn--bcher-kva.example>,\r\n bo@xn--strae-oqa.example\r\n"},
		{"@ in a quoted name and a comment", "To: \"jo@bücher\" <jo@bücher.example> (bo@straße)\r\n", "To: \"jo@bücher\" <jo@xn--bcher-kva.example> (bo@straße)\r\n"},
		{"escaped quote in a name", "To: \"a \\\"q@ü\" <b@ü.example>\r\n", "To: \"a \\\"q@ü\" <b@xn--tda.example>\r\n"},
		{"empty group", "To: undisclosed-recipients:;\r\n", "To: undisclosed-recipients:;\r\n"},
		{"empty field", "Cc:\r\n", "Cc:\r\n"},
		{"domain literal", "To: <a@[192.0.2.1]>\r\n", "To: <a@[192.0.2.1]>\r\n"},
		{"non-ASCII local part keeps it", "To: jö@bücher.example\r\n", "To: jö@xn--bcher-kva.example\r\n"},
		{"obsolete space before the colon", "Reply-To : jo@bücher.example\r\n", "Reply-To: jo@xn--bcher-kva.example\r\n"},
		{"read-receipt field", "Disposition-Notification-To: jo@bücher.example\r\n", "Disposition-Notification-To: jo@xn--bcher-kva.example\r\n"},
		{"two To fields", "To: a@ü.example\r\nTo: b@b.example\r\n", "To: a@xn--tda.example\r\nTo: b@b.example\r\n"},
		{"bare LF lines", "To: jo@bücher.example\nSubject: x\n", "To: jo@xn--bcher-kva.example\r\nSubject: x\r\n"},
	} {
		in := strings.ReplaceAll(c.in, "\n", "\n")
		out, err := AddressHeaders([]byte(in + "Subject: s\r\n\r\nbody for jo@bücher.example\r\n"))
		if err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
			continue
		}
		if !strings.HasPrefix(string(out), c.want) || !strings.HasSuffix(string(out), "\r\n\r\nbody for jo@bücher.example\r\n") {
			t.Errorf("%s: got\n%q\nwant it to start with\n%q", c.name, out, c.want)
		}
	}
}

// A header no single reading fits is refused as final with 554 5.6.0, so
// the sender gets a bounce or a notice and nothing goes out ambiguous.
func TestAddressHeadersThatCanBeReadTwoWaysAreRefused(t *testing.T) {
	for _, c := range []struct{ name, head string }{
		{"missing closing quote, Unicode domain", "To: \"unbalanced <jo@bücher.example>\r\n"},
		{"missing closing quote, ASCII", "From: \"Jo <jo@b.example>\r\n"},
		{"unclosed comment", "Cc: jo@b.example (note\r\n"},
		{"unclosed comment after the @", "To: jo@(note bücher.example\r\n"},
		{"comment closed but never opened", "To: jo@b.example)\r\n"},
		{"unclosed angle bracket", "To: Jo <jo@b.example\r\n"},
		{"address inside another", "To: <a<b@c.example>>\r\n"},
		{"unclosed domain literal", "To: a@[192.0.2.1\r\n"},
		{"no domain after the @", "To: jo@\r\n"},
		{"no domain before a comma", "To: jo@ , bo@b.example\r\n"},
		{"domain that is not a valid name", "To: jo@-bücher.example\r\n"},
		{"empty label", "To: jo@bücher..example\r\n"},
		{"semicolon instead of comma, Unicode domain", "To: a@bü.example; c@d.example\r\n"},
		{"@ in an unquoted name, Unicode domain", "To: jo@b.example <jo@cü.example>\r\n"},
		{"source route, Unicode domain", "To: <@r.example:jo@bü.example>\r\n"},
		{"NUL in the field", "To: jo\x00@b.example\r\n"},
		{"escape at the end of a quote", "To: \"jo\\\r\n"},
		{"two From fields", "From: a@b.example\r\nFrom: c@d.example\r\n"},
		{"two Reply-To fields", "Reply-To: a@b.example\r\nReply-To: c@d.example\r\n"},
		{"two Sender fields", "Sender: a@b.example\r\nSender: c@d.example\r\n"},
		{"a line that is not a field", "From: a@b.example\r\nnot a field\r\n"},
		{"field name with a space inside", "Fr om: a@b.example\r\n"},
		{"fold before any field", " To: a@b.example\r\n"},
	} {
		_, err := AddressHeaders([]byte(c.head + "Subject: s\r\n\r\nbody\r\n"))
		var te *textproto.Error
		if !errors.As(err, &te) || te.Code != 554 || !strings.HasPrefix(te.Msg, "5.6.0 ") {
			t.Errorf("%s: got %v, want a 554 5.6.0 refusal", c.name, err)
		}
	}
}

// An ASCII field that needs no change is left as the sender wrote it, even
// in an obsolete or odd form, as Postfix and Exim pass it. It can hold no
// Unicode domain, and nothing is converted, so there is nothing to misread.
func TestOddButASCIIFieldsGoOutAsTheyAre(t *testing.T) {
	for _, f := range []string{
		"To: Smith, John <j@x.example>\r\n",
		"To: a@b.example; c@d.example\r\n",
		"To: taro..yamada@docomo.ne.jp, a.@b.example\r\n",
		"To: a@example.com.\r\n",
		"To: <@r.example:jo@b.example>\r\n",
		"From: MAILER-DAEMON\r\n",
		"To: a@b.example\r\nCc: c@d.example\r\nCc: e@f.example\r\n",
	} {
		in := f + "Subject: s\r\n\r\nx\r\n"
		if out, err := AddressHeaders([]byte(in)); err != nil || string(out) != in {
			t.Errorf("%q: got %q, %v", f, out, err)
		}
	}
}

// Go's mail parser drops the quotes of a quoted local part. Written back,
// the local part is quoted again, so the address still works and still
// passes the checks.
func TestQuotedLocalPartsAreQuotedAgain(t *testing.T) {
	for in, want := range map[string]string{
		"john doe@example.com":        `"john doe"@example.com`,
		`a"b@example.com`:             `"a\"b"@example.com`,
		"a@b@example.com":             `"a@b"@example.com`,
		`"ab"@example.com`:            `"\"ab\""@example.com`,
		"jo.smith+tag@example.com":    "jo.smith+tag@example.com",
		"taro..yamada@docomo.ne.jp":   "taro..yamada@docomo.ne.jp",
		"jö@bücher.example":           "jö@bücher.example",
		"MAILER-DAEMON":               "MAILER-DAEMON",
		"a> NOTIFY=SUCCESS@x.example": `"a> NOTIFY=SUCCESS"@x.example`,
	} {
		if got := QuoteAddress(in); got != want {
			t.Errorf("QuoteAddress(%q) = %q, want %q", in, got, want)
		}
	}
	if err := CheckEnvelope(QuoteAddress("john doe@example.com"), QuoteAddress("a@b@example.com")); err != nil {
		t.Errorf("quoted addresses refused: %v", err)
	}
	if err := CheckEnvelope("", QuoteAddress("a> NOTIFY=SUCCESS@x.example")); err == nil {
		t.Error("a quoted '>' was taken")
	}
	in := "To: <" + QuoteAddress("john doe@example.com") + ">, Jo <" + QuoteAddress("jo smith@bücher.example") + ">\r\n\r\nx\r\n"
	if out, err := AddressHeaders([]byte(in)); err != nil || !strings.Contains(string(out), `<"jo smith"@xn--bcher-kva.example>`) {
		t.Errorf("got %q, %v", out, err)
	}
}

// The second review: a domain literal with a control letter, a folded line
// with nothing on it, and a From the parser reads another way are refused.
func TestSecondReviewCasesAreRefused(t *testing.T) {
	for name, field := range map[string]string{
		"NUL in a literal":       "To: a@[\x00]\r\n",
		"DEL in a literal":       "To: a@[\x01\x7f]\r\n",
		"blank folded line":      "To: a@b.example\r\n \r\nX: y\r\n",
		"From read two ways":     "From: a@good.example <b@evil.example>\r\n",
		"Reply-To read two ways": "Reply-To: a@good.example <b@evil.example>\r\n",
	} {
		_, err := AddressHeaders([]byte(field + "\r\nx\r\n"))
		var te *textproto.Error
		if !errors.As(err, &te) || te.Code != 554 {
			t.Errorf("%s: got %v", name, err)
		}
	}
	for _, ok := range []string{"From: Jo <jo@b.example>\r\n", "From: jo@b.example (Jo)\r\n", "From: MAILER-DAEMON\r\n", "Reply-To: \"Smith, Jo\" <jo@b.example>\r\n"} {
		if _, err := AddressHeaders([]byte(ok + "\r\nx\r\n")); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
}

// Fields that hold no addresses are not checked as address fields.
func TestOtherFieldsAreLeftAsTheyAre(t *testing.T) {
	in := "From: a@b.example\r\nSubject: \"half (quoted @ ü\r\nX-Note: a@b@c\r\n\r\nbody\r\n"
	out, err := AddressHeaders([]byte(in))
	if err != nil || string(out) != in {
		t.Fatalf("got %q, %v", out, err)
	}
}

// RFC 5321 section 4.1.2: the path is written between '<' and '>'. An
// address that could close it early and carry a parameter or a command of
// its own is refused, for the sender and every recipient.
func TestEnvelopeAddressesCannotCarryParameters(t *testing.T) {
	for in, want := range map[string]string{
		"jö@bücher.example":       "jö@xn--bcher-kva.example",
		"jo@bücher.example.":      "jo@xn--bcher-kva.example",
		"john doe@bücher.example": `"john doe"@xn--bcher-kva.example`,
		"a@[192.0.2.1]":           "a@[192.0.2.1]",
		"a@b.example":             "a@b.example",
		"":                        "",
	} {
		if got, err := WireAddress(in); err != nil || got != want {
			t.Errorf("WireAddress(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"a@b\u3000c.example", "a@", "nodomain"} {
		if got, err := WireAddress(in); err == nil {
			if CheckEnvelope("", got) == nil {
				t.Errorf("WireAddress(%q) = %q was taken", in, got)
			}
		}
	}

	good := []string{"a@b.example", "jö@xn--bcher-kva.example", "a+tag@b.example", "a@[192.0.2.1]", "a@[IPv6:2001:db8::1]", `"a@b"@c.example`, `"jo smith"@c.example`, `"a\"b"@c.example`, "taro..yamada@docomo.ne.jp", ".a@c.example", "a@example.com."}
	for _, a := range good {
		if err := CheckEnvelope(a, a); err != nil {
			t.Errorf("%q refused: %v", a, err)
		}
	}
	if err := CheckEnvelope("", "a@b.example"); err != nil {
		t.Errorf("the null reverse-path was refused: %v", err)
	}
	bad := []string{"a@b.example> NOTIFY=SUCCESS", "a@b.example>\r\nRSET", "a b@c.example", "<a@b.example>", `"a> NOTIFY=SUCCESS"@b.example`, `"a"b@c.example`, `"a@c.example`, `"a\>"@c.example`, "a@[x>NOTIFY=NEVER]", `a@["x"]`, "a@\xff\xfe", "a\xc0\x80@x.com", "a@bü.example", "a@b\u00a0c.example", "a\u0085b@c.example", "a\u3000b@c.example", "a\u00a0b@c.example",
		"a@b.example,c@d.example", "a@", "@b.example", "nodomain", "a\x00@b.example", "a@b.example\t", "a(c)@b.example"}
	for _, a := range bad {
		var te *textproto.Error
		if err := CheckEnvelope("ok@b.example", a); !errors.As(err, &te) || te.Code != 553 || !strings.HasPrefix(te.Msg, "5.1.3") {
			t.Errorf("recipient %q: got %v", a, err)
		}
		if err := CheckEnvelope(a, "ok@b.example"); !errors.As(err, &te) || te.Code != 553 || !strings.HasPrefix(te.Msg, "5.1.7") {
			t.Errorf("sender %q: got %v", a, err)
		}
	}
}

// Relay mode (an SMTP account such as Resend): a refused header is refused
// before any connection, and a repaired one goes out with ASCII domains.
func TestRelayModeRefusesBeforeConnectingAndSendsRepairedHeaders(t *testing.T) {
	dialled := false
	r := Relay{Host: "localhost", Port: "587", Username: "u", Password: "p",
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialled = true
			return nil, errors.New("dial not expected")
		}}
	err := r.Send(context.Background(), "reply+t@example.com", "c@mail.example", []byte("From: reply+t@example.com\r\nTo: \"unbalanced <jo@bücher.example>\r\n\r\nx\r\n"))
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code != 554 || dialled {
		t.Fatalf("got %v (dialled %v), want a 554 refusal with no connection", err, dialled)
	}
	err = r.Send(context.Background(), "reply+t@example.com", "c@mail.example> NOTIFY=SUCCESS", []byte("Subject: x\r\n\r\nx\r\n"))
	if !errors.As(err, &te) || te.Code != 553 || dialled {
		t.Fatalf("got %v (dialled %v), want a 553 refusal with no connection", err, dialled)
	}

	cert, pool := testCert(t)
	srv := startTLSServer(t, serverConfig(cert, 0))
	srv.ext = []string{"8BITMIME"}
	ok := Relay{Host: "localhost", Port: srv.port, HelloName: "example.com", roots: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := ok.Send(ctx, "reply+t@example.com", "c@mail.example", []byte("From: reply+t@example.com\r\nTo: jo@\r\n bücher.example\r\nSubject: x\r\n\r\nx\r\n")); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if !strings.Contains(string(srv.data), "To: jo@xn--bcher-kva.example\r\n") || strings.Contains(string(srv.data), "bücher") {
		t.Fatalf("sent %q", srv.data)
	}
}

// A later recipient that could carry a parameter is left out and returned
// as refused. The others still get the mail.
func TestALaterBadRecipientIsLeftOut(t *testing.T) {
	srv, refused, err := sendMany(t, "", "jane@customer.example", "x@y.example> NOTIFY=SUCCESS")
	if err != nil {
		t.Fatal(err)
	}
	if refused["x@y.example> NOTIFY=SUCCESS"] == nil {
		t.Fatalf("refused %v", refused)
	}
	if strings.Contains(strings.Join(srv.lines, "\n"), "NOTIFY") {
		t.Fatalf("the parameter reached the server: %q", srv.lines)
	}
}

// In relay mode too, an envelope address goes out with its domain in ASCII
// and its local part quoted where it must be. A server without SMTPUTF8
// still takes an ASCII mailbox at a Unicode domain, so that mail is
// delivered, not bounced. A domain with no valid ASCII form is left out.
func TestRelayModeEnvelopeIsWrittenInWireForm(t *testing.T) {
	srv, refused, err := sendMany(t, "", "jo@bücher.example", "john doe@mail.example", "x@b\u3000c.example")
	if err != nil {
		t.Fatal(err)
	}
	if refused["x@b\u3000c.example"] == nil || len(refused) != 1 {
		t.Fatalf("refused %v", refused)
	}
	lines := strings.Join(srv.lines, "\n")
	for _, want := range []string{"RCPT TO:<jo@xn--bcher-kva.example>", `RCPT TO:<"john doe"@mail.example>`} {
		if !strings.Contains(lines, want) {
			t.Errorf("no %q in %q", want, lines)
		}
	}
	if strings.Contains(lines, "SMTPUTF8") || strings.Contains(lines, "bücher") {
		t.Errorf("sent %q", lines)
	}
}
