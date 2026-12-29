package pipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// zoneAnswer is what the fake validating resolver says to one query.
type zoneAnswer struct {
	rcode dnsmessage.RCode
	ad    bool
	txt   []string // TXT strings, one record each
	srv   string   // SRV target, port 7443
	tlsa  []byte
}

// zoneDNS is a fake validating resolver whose answer depends on the name
// and type asked. answer is called under a lock, so it may read state the
// test changes between sends.
func zoneDNS(t *testing.T, answer func(name string, qtype dnsmessage.Type) zoneAnswer) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			a := answer(strings.ToLower(q.Name.String()), q.Type)
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, AuthenticData: a.ad, RCode: a.rcode, RecursionAvailable: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if a.rcode == dnsmessage.RCodeSuccess {
				hdr := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 300}
				switch {
				case q.Type == dnsmessage.TypeTXT:
					for _, s := range a.txt {
						b.TXTResource(hdr, dnsmessage.TXTResource{TXT: []string{s}})
					}
				case q.Type == dnsmessage.TypeSRV && a.srv != "":
					tn, _ := dnsmessage.NewName(a.srv)
					b.SRVResource(hdr, dnsmessage.SRVResource{Priority: 10, Port: 7443, Target: tn})
				case q.Type == typeTLSA && a.tlsa != nil:
					b.UnknownResource(hdr, dnsmessage.UnknownResource{Type: typeTLSA, Data: a.tlsa})
				}
			}
			out, err := b.Finish()
			if err == nil {
				pc.WriteTo(out, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// firstContact is a domain b.example that publishes a policy and signed
// DANE records, and c.example, a signed zone that runs no AliasZero. txt
// is what the validating resolver says about b.example's TXT record.
type firstContact struct {
	mu      sync.Mutex
	txt     zoneAnswer
	srv     zoneAnswer // b.example's SRV answer
	signal  string
	policy  []byte
	fetches int
	fetchOK bool
}

func newFirstContact(t *testing.T) (*firstContact, *Resolver, *Sealer, *capture, *bytes.Buffer, *time.Time) {
	t.Helper()
	now := t0
	lk := lineKey(t)
	p := NewPolicy("b.example", lk, []*SealPublic{sealKey(t, t0).Public}, 24*time.Hour)
	fc := &firstContact{policy: p.Marshal(), fetchOK: true}
	fc.signal = Signal(fc.policy)
	fc.txt = zoneAnswer{ad: true, txt: []string{fc.signal}}
	fc.srv = zoneAnswer{ad: true, srv: "line.b.example."}
	pin := tlsaData(t, PinOfKey(lk.Public().(ed25519.PublicKey)))
	srvB := "_" + srvService + "._" + srvProto + ".b.example."
	server := zoneDNS(t, func(name string, qtype dnsmessage.Type) zoneAnswer {
		fc.mu.Lock()
		defer fc.mu.Unlock()
		switch {
		case name == SignalName("b.example")+"." && qtype == dnsmessage.TypeTXT:
			return fc.txt
		case name == srvB && qtype == dnsmessage.TypeSRV:
			return fc.srv
		case name == "_7443._udp.line.b.example." && qtype == typeTLSA:
			return zoneAnswer{ad: true, tlsa: pin}
		}
		// Everything else, c.example included, is a validated "no such
		// name".
		return zoneAnswer{rcode: dnsmessage.RCodeNameError, ad: true}
	})
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	r := &Resolver{
		DANE: &DNSSEC{Server: server, Timeout: 2 * time.Second},
		Fetch: func(_ context.Context, d string) ([]byte, error) {
			fc.mu.Lock()
			defer fc.mu.Unlock()
			fc.fetches++
			if d == "b.example" && fc.fetchOK {
				return fc.policy, nil
			}
			return nil, errors.New("connection refused")
		},
		Now: func() time.Time { return now },
		Log: log,
	}
	out := &capture{}
	s := &Sealer{Next: out, Resolver: r, Signer: lineKey(t), Now: func() time.Time { return now }, Stats: &Stats{}, Log: log}
	return fc, r, s, out, &logs, &now
}

func (fc *firstContact) set(f func(*firstContact)) {
	fc.mu.Lock()
	f(fc)
	fc.mu.Unlock()
}

// A TXT answer that can't be had (SERVFAIL) is unknown, not "this domain
// has no policy". When the domain's SRV and TLSA records are DNSSEC signed
// and valid, it runs AliasZero, so its first mail waits instead of going
// plain. Mail to other domains is not held.
func TestFirstContactTXTServfailWithSignedDANEWaits(t *testing.T) {
	fc, _, s, out, logs, now := newFirstContact(t)
	fc.set(func(fc *firstContact) { fc.txt = zoneAnswer{rcode: dnsmessage.RCodeServerFailure} })
	sealed, err := sendOnce(t, s, out)
	if sealed || out.raw != nil || !errors.Is(err, ErrSealFailed) {
		t.Fatalf("TXT SERVFAIL with signed DANE: sealed %v, sent %v, err %v (want it to wait)", sealed, out.raw != nil, err)
	}
	if !strings.Contains(logs.String(), "waits") {
		t.Fatalf("no log line says the mail waits:\n%s", logs)
	}
	out.raw = nil
	if err := s.Send(context.Background(), "sam@a.example", "x@c.example", []byte(innerMsg)); err != nil || out.raw == nil || IsSealed(out.raw) {
		t.Fatalf("mail to a domain without AliasZero: %v", err)
	}
	// DNS answers again: the mail goes out sealed on its next try, with
	// nothing cached in between.
	fc.set(func(fc *firstContact) { fc.txt = zoneAnswer{ad: true, txt: []string{fc.signal}} })
	*now = t0.Add(time.Second)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("after DNS answers again: sealed %v, %v", sealed, err)
	}
}

// One forged "no such name" for the TXT record that the validating resolver
// did not vouch for (no AD bit) is not a negative answer. The mail waits,
// the wait is logged, and nothing is cached as "no policy": once DNS
// answers again the next mail goes out sealed.
func TestFirstContactUnvalidatedNXWithSignedDANEWaits(t *testing.T) {
	fc, _, s, out, logs, now := newFirstContact(t)
	fc.set(func(fc *firstContact) { fc.txt = zoneAnswer{rcode: dnsmessage.RCodeNameError} })
	sealed, err := sendOnce(t, s, out)
	if sealed || out.raw != nil || !errors.Is(err, ErrSealFailed) {
		t.Fatalf("unvalidated NXDOMAIN with signed DANE: sealed %v, sent %v, err %v (want it to wait)", sealed, out.raw != nil, err)
	}
	if !strings.Contains(logs.String(), "waits") {
		t.Fatalf("no log line says the mail waits:\n%s", logs)
	}
	fc.set(func(fc *firstContact) { fc.txt = zoneAnswer{ad: true, txt: []string{fc.signal}} })
	*now = t0.Add(time.Second)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("right after DNS answers again: sealed %v, %v", sealed, err)
	}
}

// Sealed mail from a domain whose TXT answer is unknown but whose DANE
// records are signed can't be judged as mail from a domain without keys.
func TestUnknownTXTWithSignedDANEMarksKeysUnknown(t *testing.T) {
	fc, r, _, _, _, _ := newFirstContact(t)
	fc.set(func(fc *firstContact) { fc.txt = zoneAnswer{rcode: dnsmessage.RCodeServerFailure} })
	tr, err := r.Lookup(context.Background(), "b.example")
	if err != nil || !tr.PolicyMissing || tr.Seal != nil || tr.Source != SourceDANE {
		t.Fatalf("%+v %v", tr, err)
	}
}

// When the domain's DANE records can't be checked either and nothing is
// kept for it, nothing shows that it runs AliasZero, and most domains whose
// DNS fails this way don't. Its mail goes as before this feature, as
// MTA-STS treats a first contact (RFC 8461 section 3.3), so replies to
// people who never run AliasZero are not held while DNS fails.
func TestFirstContactTXTAndSRVServfailGoesAsBefore(t *testing.T) {
	fc, _, s, out, logs, _ := newFirstContact(t)
	fc.set(func(fc *firstContact) {
		fc.txt = zoneAnswer{rcode: dnsmessage.RCodeServerFailure}
		fc.srv = zoneAnswer{rcode: dnsmessage.RCodeServerFailure}
	})
	if sealed, err := sendOnce(t, s, out); sealed || out.raw == nil || err != nil {
		t.Fatalf("TXT and SRV SERVFAIL, nothing kept: sealed %v, sent %v, %v (want it sent as before)", sealed, out.raw != nil, err)
	}
	if !strings.Contains(logs.String(), "can't be checked now and nothing is kept") {
		t.Fatalf("the log does not say why:\n%s", logs.String())
	}
	fc.set(func(fc *firstContact) {
		fc.txt = zoneAnswer{ad: true, txt: []string{fc.signal}}
		fc.srv = zoneAnswer{ad: true, srv: "line.b.example."}
	})
	out.raw = nil
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("right after DNS answers again: sealed %v, %v", sealed, err)
	}
}

// A domain whose policy is kept still waits while its DNS fails.
func TestKeptDomainWaitsWhileTXTAndSRVFail(t *testing.T) {
	fc, r, s, out, _, _ := newFirstContact(t)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("first send: sealed %v, %v", sealed, err)
	}
	fc.set(func(fc *firstContact) {
		fc.txt = zoneAnswer{rcode: dnsmessage.RCodeServerFailure}
		fc.srv = zoneAnswer{rcode: dnsmessage.RCodeServerFailure}
	})
	r.mu.Lock()
	for k, e := range r.cache {
		e.until = time.Time{}
		r.cache[k] = e
	}
	r.mu.Unlock()
	out.raw = nil
	if sealed, err := sendOnce(t, s, out); out.raw != nil && !sealed {
		t.Fatalf("kept domain with DNS failing: sent plain (%v)", err)
	}
}

// The first mail to a domain with signed DANE records waits when its
// policy can't be fetched, since its keys are unknown, not absent.
func TestFirstContactPolicyFetchFailsWithSignedDANEWaits(t *testing.T) {
	fc, _, s, out, _, now := newFirstContact(t)
	fc.set(func(fc *firstContact) { fc.fetchOK = false })
	if sealed, err := sendOnce(t, s, out); sealed || out.raw != nil || !errors.Is(err, ErrSealFailed) {
		t.Fatalf("policy fetch failed with signed DANE: sealed %v, sent %v, %v (want it to wait)", sealed, out.raw != nil, err)
	}
	fc.set(func(fc *firstContact) { fc.fetchOK = true })
	*now = t0.Add(6 * time.Minute)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("after the policy can be fetched: sealed %v, %v", sealed, err)
	}
}

// A domain whose zone is not signed keeps today's first-contact behaviour,
// but an unvalidated "no such name" is not kept as "no policy": once the
// domain publishes one, the next mail is sealed.
func TestUnvalidatedNegativeIsNotCached(t *testing.T) {
	fc, _, s, out, _, now := newFirstContact(t)
	fc.set(func(fc *firstContact) {
		fc.txt = zoneAnswer{rcode: dnsmessage.RCodeNameError}
		fc.srv = zoneAnswer{rcode: dnsmessage.RCodeNameError} // no AD: unsigned zone
	})
	if sealed, err := sendOnce(t, s, out); sealed || err != nil || out.raw == nil {
		t.Fatalf("unsigned zone, no TXT: sealed %v, %v", sealed, err)
	}
	fc.set(func(fc *firstContact) { fc.txt = zoneAnswer{txt: []string{fc.signal}} })
	*now = t0.Add(time.Second)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("a second later, with the TXT record answered: sealed %v, %v", sealed, err)
	}
}

// A validated "no such name" is a real negative answer, kept for
// NegativeTTL.
func TestValidatedNegativeIsCached(t *testing.T) {
	var asked int
	var mu sync.Mutex
	server := zoneDNS(t, func(name string, qtype dnsmessage.Type) zoneAnswer {
		mu.Lock()
		defer mu.Unlock()
		if qtype == dnsmessage.TypeTXT {
			asked++
		}
		return zoneAnswer{rcode: dnsmessage.RCodeNameError, ad: true}
	})
	now := t0
	r := &Resolver{DANE: &DNSSEC{Server: server, Timeout: 2 * time.Second}, Now: func() time.Time { return now }}
	for i := 0; i < 2; i++ {
		if _, err := r.Lookup(context.Background(), "c.example"); !errors.Is(err, ErrNotPublished) {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked != 1 {
		t.Fatalf("TXT asked %d times, want once", asked)
	}
}

// closedUDP is a loopback address where nothing listens, as when the
// server's own validating resolver is not running.
func closedUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	return addr
}

// When this server's own validating resolver is not running at all, no one
// on the network made that happen, and holding the mail would hold every
// reply to a domain this server never met, to Gmail and Outlook users too.
// Mail to a domain with nothing kept goes as before this feature, and the
// log says why. A domain whose policy is kept still waits.
func TestResolverNotRunningKeepsFirstContactMailFlowing(t *testing.T) {
	_, r, s, out, logs, _ := newFirstContact(t)
	r.DANE = &DNSSEC{Server: closedUDP(t), Timeout: 2 * time.Second}
	sealed, err := sendOnce(t, s, out)
	if sealed || err != nil || out.raw == nil {
		t.Fatalf("resolver not running, first contact: sealed %v, sent %v, %v (want it sent as before)", sealed, out.raw != nil, err)
	}
	if !strings.Contains(logs.String(), "resolver is not running") {
		t.Fatalf("the log does not say the resolver is not running:\n%s", logs.String())
	}
}

func TestResolverNotRunningStillHoldsAKeptDomain(t *testing.T) {
	_, r, s, out, _, _ := newFirstContact(t)
	if sealed, err := sendOnce(t, s, out); !sealed || err != nil {
		t.Fatalf("first send: sealed %v, %v", sealed, err)
	}
	r.DANE = &DNSSEC{Server: closedUDP(t), Timeout: 2 * time.Second}
	r.mu.Lock()
	for k, e := range r.cache {
		e.until = time.Time{}
		r.cache[k] = e
	}
	r.mu.Unlock()
	out.raw = nil
	sealed, err := sendOnce(t, s, out)
	if out.raw != nil && !sealed {
		t.Fatalf("resolver not running, kept domain: sent plain (%v)", err)
	}
}
