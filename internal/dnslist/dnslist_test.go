package dnslist

import (
	"errors"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSplit(t *testing.T) {
	for in, want := range map[string][]string{
		"":                             nil,
		"127.0.0.1:53":                 {"127.0.0.1:53"},
		" 127.0.0.1:53 , [::1]:5353 ,": {"127.0.0.1:53", "[::1]:5353"},
		"127.0.0.1:53,,127.0.0.1:5353": {"127.0.0.1:53", "127.0.0.1:5353"},
	} {
		if got := Split(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Split(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTryNext(t *testing.T) {
	if !TryNext(0, errors.New("i/o timeout")) || !TryNext(dnsmessage.RCodeServerFailure, nil) {
		t.Fatal("no answer and SERVFAIL go to the next resolver")
	}
	if TryNext(dnsmessage.RCodeSuccess, nil) || TryNext(dnsmessage.RCodeNameError, nil) {
		t.Fatal("an answer, NXDOMAIN included, is final")
	}
}
