package pipe

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

// To search for new inputs:
// go test ./internal/pipe -run '^$' -fuzz FuzzParsePolicy -fuzztime 60s

func FuzzParsePolicy(f *testing.F) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	lk := ed25519.NewKeyFromSeed(seed)
	sk, err := NewSealKey(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(NewPolicy("a.example", lk, []*SealPublic{sk.Public}, DefaultMaxAge).Marshal())
	f.Add(NewPolicy("a.example", lk, nil, time.Hour).Marshal())
	f.Add([]byte("version: AZ1\ndomain: a.example\nline-key: AAAA\n"))
	f.Add([]byte("version: AZ1\r\nversion: AZ1\r\n"))
	f.Add([]byte("seal-key: 647a x y z\n"))
	f.Add([]byte("max_age: -1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePolicy(data)
		if err != nil {
			return
		}
		if p.Domain == "" || len(p.LineKey) != ed25519.PublicKeySize || len(p.Seal) > MaxSealKeys || p.MaxAge < 0 {
			t.Fatalf("policy breaks its own rules: %+v", p)
		}
		for _, s := range p.Seal {
			if !ed25519.Verify(p.LineKey, sealKeyMessage(p.Domain, s.Key), s.Sig) {
				t.Fatal("a sealing key without a valid signature was taken")
			}
		}
		// A policy that parsed writes out to one that parses the same.
		q, err := ParsePolicy(p.Marshal())
		if err != nil {
			t.Fatalf("written policy does not parse: %v", err)
		}
		if q.Domain != p.Domain || !q.LineKey.Equal(p.LineKey) || len(q.Seal) != len(p.Seal) || q.MaxAge != p.MaxAge {
			t.Fatal("policy does not round trip")
		}
	})
}

func FuzzParseSignal(f *testing.F) {
	f.Add("v=AZ1; id=abc")
	f.Add("v=AZ1;id=")
	f.Add("v=AZ2; id=x")
	f.Add(";;;")
	f.Fuzz(func(t *testing.T, txt string) {
		id, ok := ParseSignal(txt)
		if ok && (id == "" || !strings.HasPrefix(strings.TrimSpace(strings.Split(txt, ";")[0]), "v=AZ1")) {
			t.Fatalf("%q gave %q", txt, id)
		}
	})
}

func FuzzHostName(f *testing.F) {
	for _, s := range []string{"a.example", "localhost", "a..b", "-a.b", "a-.b", "x_y.example", "ex\u00e4mple.example"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, d string) {
		if !hostName(d) {
			return
		}
		if len(d) > 253 || strings.ContainsAny(d, "/?#@:[] \r\n\x00%") {
			t.Fatalf("%q taken as a host name", d)
		}
		if strings.Contains(PolicyHost(d)+PolicyPath, "//") {
			t.Fatalf("%q breaks the policy URL", d)
		}
	})
}
