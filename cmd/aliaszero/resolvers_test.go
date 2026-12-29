package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestResolverDoctor(t *testing.T) {
	old := resolverProbe
	t.Cleanup(func() { resolverProbe = old })
	resolverProbe = func(_ context.Context, server string) (bool, error) {
		switch server {
		case "127.0.0.1:53":
			return true, nil
		case "127.0.0.1:5353":
			return false, nil
		}
		return false, errors.New("connection refused")
	}
	var lines []string
	say := func(level, msg string, a ...any) { lines = append(lines, level+" "+fmt.Sprintf(msg, a...)) }
	resolverDoctor("ALIASZERO_PIPE_RESOLVER", "127.0.0.1:53,127.0.0.1:5353,127.0.0.1:5300", "pipe mail", true, say)
	out := strings.Join(lines, "\n")
	for _, want := range []string{
		"ok ALIASZERO_PIPE_RESOLVER: 127.0.0.1:53 checks DNSSEC",
		"FAIL ALIASZERO_PIPE_RESOLVER: 127.0.0.1:5353 answers without checking DNSSEC",
		"WARN ALIASZERO_PIPE_RESOLVER: 127.0.0.1:5300 did not answer",
		"ok ALIASZERO_PIPE_RESOLVER: 3 resolvers",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	lines = nil
	resolverDoctor("ALIASZERO_DANE_RESOLVER", "127.0.0.1:53", "the DANE check", true, say)
	if out := strings.Join(lines, "\n"); !strings.Contains(out, "note ALIASZERO_DANE_RESOLVER names one resolver") {
		t.Errorf("one resolver gives no note:\n%s", out)
	}
	// The pipe resolver picked from /etc/resolv.conf, not named: a stub
	// that does not validate is a warning, not a failure, on a default
	// install.
	lines = nil
	resolverDoctor("ALIASZERO_PIPE_RESOLVER", "127.0.0.1:5353", "pipe mail", false, say)
	if out := strings.Join(lines, "\n"); !strings.HasPrefix(out, "WARN ALIASZERO_PIPE_RESOLVER is not set") || strings.Contains(out, "FAIL") || strings.Contains(out, "note") || strings.Contains(out, "resolvers, asked") {
		t.Errorf("default resolver:\n%s", out)
	}
}
