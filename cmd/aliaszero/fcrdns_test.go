package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"testing"
)

type fakeAddr struct {
	host map[string][]string
	ptr  map[string][]string
}

func (f fakeAddr) Host(_ context.Context, n string) ([]string, error) {
	if v, ok := f.host[n]; ok {
		return v, nil
	}
	return nil, errors.New("no such host")
}

func (f fakeAddr) Addr(_ context.Context, ip string) ([]string, error) {
	if v, ok := f.ptr[ip]; ok {
		return v, nil
	}
	return nil, errors.New("no PTR")
}

func fcrdnsSays(ehlo string, f fakeAddr) string {
	var b strings.Builder
	fcrdnsCheck(ehlo, f, func(level, msg string, a ...any) { fmt.Fprintf(&b, level+" "+msg+"\n", a...) })
	return b.String()
}

func TestFCrDNS(t *testing.T) {
	cases := []struct {
		name, want string
		f          fakeAddr
	}{
		{"confirmed", "ok reverse DNS of 192.0.2.7 names mail.example.org and resolves back", fakeAddr{
			host: map[string][]string{"mail.example.org": {"192.0.2.7"}},
			ptr:  map[string][]string{"192.0.2.7": {"Mail.Example.org."}},
		}},
		{"no address", "WARN the EHLO name mail.example.org has no address", fakeAddr{}},
		{"no PTR", "WARN 192.0.2.7 (the address of mail.example.org) has no reverse DNS", fakeAddr{
			host: map[string][]string{"mail.example.org": {"192.0.2.7"}},
		}},
		{"other name", "WARN the reverse DNS of 192.0.2.7 names vm-1.cloud.example, not the EHLO name", fakeAddr{
			host: map[string][]string{"mail.example.org": {"192.0.2.7"}},
			ptr:  map[string][]string{"192.0.2.7": {"vm-1.cloud.example."}},
		}},
		{"two addresses, one without PTR", "WARN 2001:db8::7 (the address of mail.example.org) has no reverse DNS", fakeAddr{
			host: map[string][]string{"mail.example.org": {"192.0.2.7", "2001:db8::7"}},
			ptr:  map[string][]string{"192.0.2.7": {"mail.example.org."}},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := fcrdnsSays("mail.example.org.", c.f); !strings.Contains(got, c.want) {
				t.Fatalf("want %q in:\n%s", c.want, got)
			}
		})
	}
}

func exitSays(ehlo string, ehloIPs, exits []string, f fakeAddr) string {
	var b strings.Builder
	exitPTRCheck(ehlo, ehloIPs, exits, "ALIASZERO_EXIT_IP", f, func(level, msg string, a ...any) { fmt.Fprintf(&b, level+" "+msg+"\n", a...) })
	return b.String()
}

// The IP mail really leaves from (an exit server or a NAT) is what
// receiving servers look up, so doctor checks it as well as the EHLO
// name's own addresses.
func TestExitIPReverseDNS(t *testing.T) {
	cases := []struct {
		name, want string
		exits      []string
		f          fakeAddr
	}{
		{"confirmed", "ok reverse DNS of 198.51.100.9 (ALIASZERO_EXIT_IP) names mail.example.org and resolves back", []string{"198.51.100.9"}, fakeAddr{
			host: map[string][]string{"mail.example.org": {"192.0.2.7", "198.51.100.9"}},
			ptr:  map[string][]string{"198.51.100.9": {"mail.example.org."}},
		}},
		{"no PTR", "WARN 198.51.100.9 (ALIASZERO_EXIT_IP) has no reverse DNS", []string{"198.51.100.9"}, fakeAddr{
			host: map[string][]string{"mail.example.org": {"192.0.2.7"}},
		}},
		{"provider name", "WARN the reverse DNS of 198.51.100.9 (ALIASZERO_EXIT_IP) names vps-9.host.example, not the EHLO name", []string{"198.51.100.9"}, fakeAddr{
			ptr: map[string][]string{"198.51.100.9": {"vps-9.host.example."}},
		}},
		{"not forward-confirmed", "WARN the reverse DNS of 198.51.100.9 (ALIASZERO_EXIT_IP) names mail.example.org, but mail.example.org does not resolve back", []string{"198.51.100.9"}, fakeAddr{
			host: map[string][]string{"mail.example.org": {"192.0.2.7"}},
			ptr:  map[string][]string{"198.51.100.9": {"mail.example.org."}},
		}},
		{"already the EHLO address", "", []string{"192.0.2.7"}, fakeAddr{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := exitSays("mail.example.org", []string{"192.0.2.7"}, c.exits, c.f)
			if c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Fatalf("want %q in:\n%s", c.want, got)
			}
		})
	}
}

func TestBracketIP(t *testing.T) {
	for in, want := range map[string]string{
		"mx.google.com at your service, [198.51.100.9]\nSIZE 157286400": "198.51.100.9",
		"AM0PR01.outlook.com Hello [2001:DB8::9]":                       "2001:db8::9",
		"mx.example Hello host [IPv6:2001:db8::9]":                      "2001:db8::9",
		"mx.example Hello [not-an-ip] [198.51.100.9]":                   "198.51.100.9",
		"mx.example\nPIPELINING\nSTARTTLS":                              "",
	} {
		if got := bracketIP(in); got != want {
			t.Errorf("bracketIP(%q) = %q, want %q", in, got, want)
		}
	}
}

// askSeenIP reads the address from a real EHLO reply and sends only EHLO
// and QUIT.
func TestAskSeenIP(t *testing.T) {
	server, client := net.Pipe()
	got := make(chan string, 1)
	go func() {
		defer server.Close()
		tp := textproto.NewConn(server)
		_ = tp.PrintfLine("220 mx.example ESMTP")
		l1, _ := tp.ReadLine()
		_ = tp.PrintfLine("250-mx.example at your service, [198.51.100.9]")
		_ = tp.PrintfLine("250 STARTTLS")
		l2, _ := tp.ReadLine()
		got <- l1 + "|" + l2
	}()
	dial := func(context.Context, string, string) (net.Conn, error) { return client, nil }
	ip, err := askSeenIP(context.Background(), dial, "mx.example", "mail.example.org")
	if err != nil || ip != "198.51.100.9" {
		t.Fatalf("ip=%q err=%v", ip, err)
	}
	if lines := <-got; lines != "EHLO mail.example.org|QUIT" {
		t.Fatalf("sent %q", lines)
	}
}
