package main

import (
	"context"
	"errors"
	"fmt"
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
