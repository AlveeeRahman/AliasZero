package outqueue

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// RFC 3464 section 2: a DSN is a multipart/report of report-type
// delivery-status, with a human-readable part first and a
// message/delivery-status part second.
func TestTheNoticeIsAnRFC3464Report(t *testing.T) {
	q := store.Queued{ID: "abc123", From: "support@example.com", Rcpt: "owner@mail.example",
		Raw:     []byte("From: x@customer.example\r\nSubject: help\r\nMessage-ID: <m1@customer.example>\r\n\r\nsecret body\r\n"),
		Created: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Tries: 3}
	for _, c := range []struct {
		n      Notice
		err    error
		action string
		status string
	}{
		{Delayed, errors.New("dial tcp: i/o timeout"), "delayed", "4.4.1"},
		{Failed, errors.New("dial tcp: i/o timeout"), "failed", "5.4.7"},
		{StoppedKept, &textproto.Error{Code: 550, Msg: "5.1.1 no such user"}, "failed", "5.1.1"},
	} {
		raw := DSN("example.com", "owner@mail.example", q, c.n, c.err, time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC))
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/report" || params["report-type"] != "delivery-status" {
			t.Fatalf("content type %q %v %v", mt, params, err)
		}
		mr := multipart.NewReader(m.Body, params["boundary"])
		var types []string
		var status string
		for {
			p, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(p)
			types = append(types, p.Header.Get("Content-Type"))
			if p.Header.Get("Content-Type") == "message/delivery-status" {
				status = string(body)
			}
			if strings.Contains(string(body), "secret body") {
				t.Fatal("the original body went into the notice")
			}
		}
		if len(types) != 3 || !strings.HasPrefix(types[0], "text/plain") || types[1] != "message/delivery-status" || types[2] != "text/rfc822-headers" {
			t.Fatalf("parts %v", types)
		}
		for _, want := range []string{"Reporting-MTA: dns; example.com", "Final-Recipient: rfc822; owner@mail.example",
			"Action: " + c.action, "Status: " + c.status} {
			if !strings.Contains(status, want) {
				t.Fatalf("%v: delivery-status lacks %q:\n%s", c.n, want, status)
			}
		}
	}
}

type atHost struct {
	host string
	err  error
}

func (e atHost) Error() string     { return e.err.Error() }
func (e atHost) Unwrap() error     { return e.err }
func (e atHost) RemoteMTA() string { return e.host }

// RFC 3464 section 2.3.6: Diagnostic-Code carries the remote MTA's own reply,
// so a failure with no SMTP reply has none. Section 2.3.5: Remote-MTA names
// the host that failed. Stalwart's queue/dsn.rs writes both the same way.
func TestDiagnosticCodeOnlyForAnSMTPReply(t *testing.T) {
	q := store.Queued{ID: "abc123", From: "support@example.com", Rcpt: "owner@mail.example",
		Raw: []byte("Subject: help\r\n\r\nbody\r\n"), Created: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	now := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name     string
		err      error
		has, not []string
	}{
		{"no host reached", errors.New("dial tcp: i/o timeout"), nil,
			[]string{"Diagnostic-Code:", "Remote-MTA:"}},
		{"TLS failure at a host", fmt.Errorf("no server took it: %w", atHost{"mx1.mail.example", errors.New("tls: bad certificate")}),
			[]string{"Remote-MTA: dns; mx1.mail.example"}, []string{"Diagnostic-Code:"}},
		{"SMTP reply from a host", fmt.Errorf("no server took it: %w", atHost{"mx1.mail.example", &textproto.Error{Code: 550, Msg: "5.1.1 no such user"}}),
			[]string{"Remote-MTA: dns; mx1.mail.example", "Diagnostic-Code: smtp; 550 5.1.1 no such user", "Status: 5.1.1"}, nil},
	} {
		raw := string(DSN("example.com", "owner@mail.example", q, Failed, c.err, now))
		ds := raw[strings.Index(raw, "message/delivery-status"):]
		ds = ds[:strings.Index(ds, "text/rfc822-headers")]
		for _, w := range c.has {
			if !strings.Contains(ds, w) {
				t.Errorf("%s: lacks %q:\n%s", c.name, w, ds)
			}
		}
		for _, w := range c.not {
			if strings.Contains(ds, w) {
				t.Errorf("%s: has %q:\n%s", c.name, w, ds)
			}
		}
	}
}

// Addresses go into the notice on one line, and one with non-ASCII letters
// uses the utf-8 address type.
func TestDSNAddressesStayOnOneLine(t *testing.T) {
	q := store.Queued{ID: "q1", From: "a@relay.example", Rcpt: "jösé@mail.example\r\nBcc: x@evil.example", Raw: []byte("Subject: x\r\n\r\nhi\r\n"), Created: time.Now()}
	out := string(DSN("relay.example", "owner@relay.example\r\nCc: y@evil.example", q, Failed, errors.New("timeout"), time.Now()))
	if strings.Contains(out, "\r\nBcc:") || strings.Contains(out, "\r\nCc:") {
		t.Fatalf("a field was injected:\n%s", out)
	}
	if !strings.Contains(out, "Final-Recipient: utf-8; j\\x{F6}s\\x{E9}@mail.example\\x{20}Bcc:\\x{20}x@evil.example") {
		t.Fatalf("want the utf-8 address type:\n%s", out)
	}
}
