package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

// probeKeys signs mail with d=evil.example, a domain a prober owns and whose
// name server sees every key lookup.
type probeKeys struct {
	key     *rsa.PrivateKey
	record  string
	lookups atomic.Int32
}

func newProbeKeys(t *testing.T, f *fixture) *probeKeys {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	p := &probeKeys{key: k, record: "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)}
	inner := f.relay.cfg.LookupTXT
	f.relay.cfg.LookupTXT = func(name string) ([]string, error) {
		if strings.HasSuffix(name, "._domainkey.evil.example") {
			p.lookups.Add(1)
			return []string{p.record}, nil
		}
		return inner(name)
	}
	return p
}

func (p *probeKeys) sign(t *testing.T, raw string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := dkim.Sign(&b, strings.NewReader(raw), &dkim.SignOptions{
		Domain: "evil.example", Selector: "p1", Signer: p.key,
		HeaderKeys: []string{"From", "To", "Subject", "Date", "Message-ID"},
	}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A guessed From at a route only owners may use must cost the relay the
// same work, and the prober's name server the same lookups, whether or not
// the guess is the owner's address. Otherwise anyone can confirm the owner's
// private address with a short list of guesses.
func TestOwnerRoutesDoTheSameWorkForAGuessedFrom(t *testing.T) {
	f := newFixture(t)
	token := f.forward(t)
	routes := map[string]struct {
		rcpt    string
		subject string
	}{
		"start address": {"reply+new.jane=customer.example@example.com", "Hello"},
		"subject start": {"support@example.com", "dan@dan.example: Hello"},
		"reply token":   {"reply+" + token + "@example.com", "Re: Question"},
	}
	for name, rt := range routes {
		t.Run(name, func(t *testing.T) {
			p := newProbeKeys(t, f)
			probe := func(from, id string) (string, int32) {
				before := p.lookups.Load()
				raw := p.sign(t, crlf("From: Guess <"+from+">\nTo: <"+rt.rcpt+">\nSubject: "+rt.subject+"\nDate: Mon, 30 Nov 2026 08:00:00 +0000\nMessage-ID: <"+id+"@evil.example>\nMIME-Version: 1.0\nContent-Type: text/plain\n\nhi\n"))
				res, err := f.relay.Handle(context.Background(), envFrom, rt.rcpt, raw)
				return answer(res, err), p.lookups.Load() - before
			}
			ownerAns, ownerDNS := probe("owner@gmail.example", name+"-o")
			strangerAns, strangerDNS := probe("someone@gmail.example", name+"-s")
			if ownerDNS != strangerDNS {
				t.Fatalf("key lookups: owner guess %d, stranger guess %d", ownerDNS, strangerDNS)
			}
			if name != "subject start" && ownerAns != strangerAns {
				t.Fatalf("answers differ: owner %q, stranger %q", ownerAns, strangerAns)
			}
		})
	}
}

// A Subject start written to reply+new.<support>@ by anyone but a proven
// owner is refused for good, with the stranger's answer, not deferred as a
// temporary failure the sender would retry for days.
func TestASubjectStartAddressRefusesStrangersForGood(t *testing.T) {
	f := newFixture(t)
	rcpt := "reply+new.support@example.com"
	for _, from := range []string{"someone@stranger.example", "owner@gmail.example"} {
		raw := []byte(subjectStartMail(from, rcpt, "dan@dan.example: Hello", from+".id"))
		_, err := f.relay.Handle(context.Background(), envFrom, rcpt, raw)
		var rej Rejected
		if !errors.As(err, &rej) || rej.Reason != notOwner {
			t.Fatalf("from %s: got %v, want the stranger refusal", from, err)
		}
	}
}
