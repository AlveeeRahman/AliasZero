package directsend

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeResolverRCode answers every question with AD set. A TLSA question
// for a name that fails(name) gets SERVFAIL. An MX question gets mxFor's
// records, since with DANE on the MX hosts come from this resolver. Every
// other answer is NOERROR with no records.
func fakeResolverRCode(t *testing.T, fails func(name string) bool, mxFor func(name string) []*net.MX) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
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
			rcode := dnsmessage.RCodeSuccess
			if q.Type == typeTLSA && fails(q.Name.String()) {
				rcode = dnsmessage.RCodeServerFailure
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, AuthenticData: true, RCode: rcode})
			b.EnableCompression()
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if q.Type == dnsmessage.TypeMX && mxFor != nil {
				for _, m := range mxFor(q.Name.String()) {
					b.MXResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.MXResource{Pref: m.Pref, MX: dnsmessage.MustNewName(m.Host)})
				}
			}
			if out, err := b.Finish(); err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// RFC 7672 section 2.1.1: when the TLSA lookup for one MX host fails, that
// host is treated as unreachable and the other MX hosts are still tried.
// Only when every host is dropped does the mail wait.
func TestAFailedTLSALookupSkipsOnlyThatHost(t *testing.T) {
	leaf, key := cert(t, "b.mail.example", nil, nil, true)
	b := newMX(t, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}, &mx{starttls: true})
	addr := map[string]string{"a.mail.example": "127.0.0.1:1", "b.mail.example": "127.0.0.1:" + b.port}
	mxs := map[string][]*net.MX{"mail.example": {{Host: "a.mail.example.", Pref: 5}, {Host: "b.mail.example.", Pref: 10}}}
	mxFor := func(name string) []*net.MX { return mxs[strings.TrimSuffix(name, ".")] }
	s := &Sender{
		TLS:      Encrypt,
		Resolver: fakeDNS{mx: mxs},
		DANE: &DANE{Timeout: 2 * time.Second, Resolver: fakeResolverRCode(t, func(name string) bool {
			return strings.HasPrefix(name, "_25._tcp.a.mail.example")
		}, mxFor)},
		Dial: func(ctx context.Context, network, hostport string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(hostport)
			return (&net.Dialer{}).DialContext(ctx, network, addr[h])
		},
	}
	if err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg)); err != nil {
		t.Fatalf("a failed TLSA lookup on the first MX held the mail for the whole domain: %v", err)
	}
	if _, ok := b.received(); !ok {
		t.Fatal("the second MX did not get the message")
	}

	s.DANE = &DANE{Timeout: 2 * time.Second, Resolver: fakeResolverRCode(t, func(string) bool { return true }, mxFor)}
	err := s.Send(context.Background(), "a@relay.example", "someone@mail.example", []byte(msg))
	if err == nil {
		t.Fatal("sent although the TLSA lookup failed for every MX host")
	}
	if te := (*textproto.Error)(nil); errors.As(err, &te) && te.Code >= 500 {
		t.Fatalf("a failed TLSA lookup on every host must be temporary: %v", err)
	}
}
