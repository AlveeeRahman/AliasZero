package relay

import (
	"context"
	"strings"
	"testing"
)

const newsletter = `From: News <news@news.example>
To: support@example.com
Subject: Weekly news
Date: Mon, 30 Nov 2026 07:00:00 +0000
Message-ID: <n1@news.example>
List-Id: Weekly News <weekly.news.example>
List-Unsubscribe: <mailto:leave@news.example?subject=leave>, <https://news.example/u/abc123>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

This week.
`

var listKeys = []string{"From", "To", "Subject", "Date", "Message-ID", "List-Id", "List-Unsubscribe", "List-Unsubscribe-Post"}

func forwardOf(t *testing.T, f *fixture, raw []byte) *Message {
	t.Helper()
	res, err := f.relay.Handle(context.Background(), envFrom, "support@example.com", raw)
	if err != nil || res != Forwarded {
		t.Fatalf("got %v %v", res, err)
	}
	return header(t, f.sender.out[len(f.sender.out)-1].raw)
}

func TestSignedListHeadersAreKept(t *testing.T) {
	f := newFixtureAt(t, "owner@gmail.example", "news.example", "s1")
	m := forwardOf(t, f, signWith(t, f, crlf(newsletter), listKeys))
	if got := m.Header.Get("List-Id"); got != "Weekly News <weekly.news.example>" {
		t.Fatalf("List-Id %q", got)
	}
	if got := m.Header.Get("List-Unsubscribe"); got != "<https://news.example/u/abc123>" {
		t.Fatalf("List-Unsubscribe %q (mailto must be dropped)", got)
	}
	if got := m.Header.Get("List-Unsubscribe-Post"); got != "List-Unsubscribe=One-Click" {
		t.Fatalf("List-Unsubscribe-Post %q", got)
	}
}

func TestUnsignedListHeadersAreDropped(t *testing.T) {
	f := newFixtureAt(t, "owner@gmail.example", "news.example", "s1")
	// Signed, but not over the List headers.
	m := forwardOf(t, f, signWith(t, f, crlf(newsletter), []string{"From", "To", "Subject", "Date", "Message-ID"}))
	for _, k := range []string{"List-Id", "List-Unsubscribe", "List-Unsubscribe-Post"} {
		if v := m.Header.Get(k); v != "" {
			t.Fatalf("%s kept without a signature over it: %q", k, v)
		}
	}
}

func TestAddedUnsubscribeLinkIsDropped(t *testing.T) {
	f := newFixtureAt(t, "owner@gmail.example", "news.example", "s1")
	signed := signWith(t, f, crlf(newsletter), listKeys)
	forged := append([]byte("List-Unsubscribe: <https://evil.example/x>\r\n"), signed...)
	m := forwardOf(t, f, forged)
	if v := m.Header.Get("List-Unsubscribe"); v != "" {
		t.Fatalf("a second, unsigned link got through: %q", v)
	}
	if v := m.Header.Get("List-Id"); v == "" {
		t.Fatal("the signed List-Id was dropped too")
	}
}

func TestListHeadersNeedAnAlignedSignature(t *testing.T) {
	// The signature is from news.example, but From claims another domain.
	f := newFixtureAt(t, "owner@gmail.example", "news.example", "s1")
	raw := strings.Replace(newsletter, "news@news.example", "news@bank.example", 1)
	m := forwardOf(t, f, signWith(t, f, crlf(raw), listKeys))
	if v := m.Header.Get("List-Unsubscribe"); v != "" {
		t.Fatalf("kept from an unaligned signature: %q", v)
	}
}

func TestHTTPSLinks(t *testing.T) {
	cases := map[string]string{
		"<mailto:a@b.example>":                        "",
		"<https://a.example/x>":                       "<https://a.example/x>",
		"<HTTPS://a.example/x>, <http://a.example/y>": "<HTTPS://a.example/x>",
		"https://a.example/no-brackets":               "",
		"<https://a.example/x>,<https://b.example/y>": "<https://a.example/x>, <https://b.example/y>",
		"<https://" + strings.Repeat("a", 1000) + ">": "",
	}
	for in, want := range cases {
		if got := httpsLinks(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
