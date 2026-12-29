package pipe

import (
	"errors"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// answerFor builds a validated answer with the given echoed question and
// answer records.
func answerFor(t *testing.T, id uint16, qname string, qtype dnsmessage.Type, add func(b *dnsmessage.Builder)) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, AuthenticData: true, RecursionAvailable: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if qname != "" {
		if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(qname), Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if add != nil {
		add(&b)
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func srvRecord(owner, target string) func(b *dnsmessage.Builder) {
	return func(b *dnsmessage.Builder) {
		_ = b.SRVResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.SRVResource{Priority: 1, Weight: 1, Port: 7443, Target: dnsmessage.MustNewName(target)})
	}
}

// Build report note 3: an answer that echoes another question is refused,
// and only records for the name asked (or a CNAME from it) count.
func TestSRVAnswerMustEchoTheQuestion(t *testing.T) {
	const name = "_aliaszero-line._udp.example.com."
	good := answerFor(t, 7, name, dnsmessage.TypeSRV, srvRecord(name, "line.example.com."))
	if got, err := parseSRV(good, 7, name); err != nil || len(got) != 1 || got[0].Target != "line.example.com." {
		t.Fatalf("good answer: %v %v", got, err)
	}
	upper := answerFor(t, 7, "_ALIASZERO-LINE._udp.Example.COM.", dnsmessage.TypeSRV, srvRecord(name, "line.example.com."))
	if got, err := parseSRV(upper, 7, name); err != nil || len(got) != 1 {
		t.Fatalf("names compare without case (RFC 4343): %v %v", got, err)
	}
	for what, ans := range map[string][]byte{
		"other name":  answerFor(t, 7, "_aliaszero-line._udp.evil.example.", dnsmessage.TypeSRV, srvRecord("_aliaszero-line._udp.evil.example.", "evil.example.")),
		"other type":  answerFor(t, 7, name, dnsmessage.TypeTXT, srvRecord(name, "evil.example.")),
		"no question": answerFor(t, 7, "", dnsmessage.TypeSRV, srvRecord(name, "evil.example.")),
	} {
		if _, err := parseSRV(ans, 7, name); !errors.Is(err, errWrongQuestion) {
			t.Errorf("%s: got %v", what, err)
		}
	}
	stray := answerFor(t, 7, name, dnsmessage.TypeSRV, func(b *dnsmessage.Builder) {
		srvRecord("_aliaszero-line._udp.evil.example.", "evil.example.")(b)
		srvRecord(name, "line.example.com.")(b)
	})
	if got, err := parseSRV(stray, 7, name); err != nil || len(got) != 1 || got[0].Target != "line.example.com." {
		t.Fatalf("a record for another name was used: %v %v", got, err)
	}
	viaCNAME := answerFor(t, 7, name, dnsmessage.TypeSRV, func(b *dnsmessage.Builder) {
		_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("_aliaszero-line._udp.host.example.net.")})
		srvRecord("_aliaszero-line._udp.host.example.net.", "line.example.net.")(b)
	})
	if got, err := parseSRV(viaCNAME, 7, name); err != nil || len(got) != 1 {
		t.Fatalf("CNAME chain: %v %v", got, err)
	}
}

func TestTLSAAnswerMustEchoTheQuestion(t *testing.T) {
	const name = "_7443._udp.line.example.com."
	rec := func(owner string) func(b *dnsmessage.Builder) {
		return func(b *dnsmessage.Builder) {
			data := append([]byte{3, 1, 1}, make([]byte, 32)...)
			_ = b.UnknownResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Type: typeTLSA, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.UnknownResource{Type: typeTLSA, Data: data})
		}
	}
	if pins, err := parseTLSA(answerFor(t, 9, name, typeTLSA, rec(name)), 9, name); err != nil || len(pins) != 1 {
		t.Fatalf("good answer: %v %v", pins, err)
	}
	if _, err := parseTLSA(answerFor(t, 9, "_7443._udp.evil.example.", typeTLSA, rec("_7443._udp.evil.example.")), 9, name); !errors.Is(err, errWrongQuestion) {
		t.Fatalf("other name: %v", err)
	}
	if pins, err := parseTLSA(answerFor(t, 9, name, typeTLSA, rec("_7443._udp.evil.example.")), 9, name); err != nil || len(pins) != 0 {
		t.Fatalf("a pin for another name was used: %v %v", pins, err)
	}
}
