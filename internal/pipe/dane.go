package pipe

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/AlveeeRahman/AliasZero/internal/dnslist"
)

// DANE for Line (RFC 6698). A Line listener's key is published as
//
//	_7443._udp.line.example.net. TLSA 3 1 1 <hex SHA-256 of the SPKI>
//
// RFC 6698 section 3 defines the _udp label for TLS and DTLS, and Line's
// pin is that same SHA-256 of the SubjectPublicKeyInfo, so usage 3
// (DANE-EE), selector 1 (SPKI) and matching type 1 (SHA-256) say exactly
// what a Line pin says.
//
// A TLSA answer is believed only when it is DNSSEC validated. Go's resolver
// neither asks for TLSA nor reports the AD (authenticated data) bit, so the
// query is sent here to a validating resolver and the AD bit is read. The AD
// bit is only as good as the path to the resolver, so as RFC 4035 section
// 4.9.3 and RFC 7672 section 2.1.1 say, the resolver must be on this host
// (127.0.0.1 or ::1) or reached over a path that is trusted some other way.
// A resolver given in the settings is trusted as given.

const typeTLSA dnsmessage.Type = 52

// TLSAName is the owner name of a Line listener's TLSA record.
func TLSAName(host string, port int) string {
	return "_" + strconv.Itoa(port) + "._udp." + strings.TrimSuffix(host, ".") + "."
}

// TLSARecord is the record text for a Line pin, for the setup command to
// print. It returns "" for a value that is not a pin.
func TLSARecord(pin string) string {
	b, ok := strings.CutPrefix(pin, "sha256/")
	if !ok {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(b)
	if err != nil || len(raw) != 32 {
		return ""
	}
	return fmt.Sprintf("3 1 1 %X", raw)
}

// DNSSEC asks a validating resolver for TLSA records.
type DNSSEC struct {
	// Server is the resolver, host:port, or a comma list of up to three
	// (internal/dnslist). The next one is asked only when the one before it
	// gave no answer or SERVFAIL.
	Server  string
	Timeout time.Duration
}

// LocalValidator returns the first nameserver in /etc/resolv.conf that is
// on this host, or "". A remote resolver's AD bit can be forged on the way,
// so none is chosen by default. Only one is taken: a second local
// nameserver, such as a stub that does not validate, is used only when the
// owner names it in ALIASZERO_PIPE_RESOLVER.
func LocalValidator(resolvConf string) string {
	f, err := os.Open(resolvConf)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && fs[0] == "nameserver" {
			if ip := net.ParseIP(fs[1]); ip != nil && ip.IsLoopback() {
				return net.JoinHostPort(fs[1], "53")
			}
		}
	}
	return ""
}

// ErrInsecure means the resolver answered without the AD bit: the zone is
// not signed, or the answer could not be validated. DANE is then not used.
var ErrInsecure = errors.New("pipe: TLSA answer is not DNSSEC validated")

// Pins returns the Line pins in DANE-EE SPKI SHA-256 records at name. No
// records is an empty list and no error. An answer without the AD bit is
// ErrInsecure.
func (d *DNSSEC) Pins(ctx context.Context, name string) ([]string, error) {
	q, id, err := tlsaQuery(name)
	if err != nil {
		return nil, err
	}
	ans, err := d.ask(ctx, q)
	if err != nil {
		return nil, err
	}
	return parseTLSA(ans, id, name)
}

// ask sends q to the resolver over UDP, and again over TCP when the UDP
// answer was cut short. With more than one resolver the next is asked when
// one gives no answer or SERVFAIL, each with its own timeout.
func (d *DNSSEC) ask(ctx context.Context, q []byte) ([]byte, error) {
	servers := dnslist.Split(d.Server)
	if len(servers) == 0 {
		return nil, errors.New("pipe: no DNSSEC resolver")
	}
	var ans, servfail []byte
	var err error
	refused := 0
	for _, srv := range servers {
		ans, err = d.askOne(ctx, srv, q)
		if errors.Is(err, syscall.ECONNREFUSED) {
			refused++
		}
		var h dnsmessage.Header
		if err == nil {
			if ph, herr := peekHeader(ans); herr == nil {
				h = ph
			}
		}
		if !dnslist.TryNext(h.RCode, err) {
			if dnslist.Overruled(servfail != nil, h.AuthenticData) {
				return servfail, nil
			}
			return ans, nil
		}
		if err == nil && servfail == nil {
			servfail = ans
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil && servfail != nil {
		return servfail, nil
	}
	if err != nil && refused == len(servers) {
		// Every resolver refused the connection: nothing listens there. On
		// a loopback address that is this machine's own resolver not
		// running, which no one on the network can cause, unlike a
		// timeout or SERVFAIL.
		return nil, fmt.Errorf("%w: %v", ErrResolverNotRunning, err)
	}
	return ans, err
}

// ErrResolverNotRunning says that no listed validating resolver accepted the
// connection at all.
var ErrResolverNotRunning = errors.New("pipe: the validating resolver is not running")

func (d *DNSSEC) askOne(ctx context.Context, server string, q []byte) ([]byte, error) {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ans, err := exchange(ctx, "udp", server, q)
	if err != nil {
		return nil, err
	}
	if h, err := peekHeader(ans); err == nil && h.Truncated {
		return exchange(ctx, "tcp", server, q)
	}
	return ans, nil
}

// SRV returns the domain's Line SRV records when the resolver validated the
// answer. DANE for the Line listener only counts when the SRV record that
// names the listener is itself DNSSEC secure, as RFC 7672 section 2.2.1 asks
// of MX records: a TLSA record found through a forged SRV answer would pin
// whatever host the forger chose. No SRV record, with a validated denial, is
// an empty list and no error. An answer without the AD bit is ErrInsecure.
func (d *DNSSEC) SRV(ctx context.Context, domain string) ([]*net.SRV, error) {
	name := "_" + srvService + "._" + srvProto + "." + strings.TrimSuffix(domain, ".") + "."
	q, id, err := dnssecQuery(name, dnsmessage.TypeSRV)
	if err != nil {
		return nil, err
	}
	ans, err := d.ask(ctx, q)
	if err != nil {
		return nil, err
	}
	return parseSRV(ans, id, name)
}

// TXT returns the TXT records at name, each record's strings joined as
// net.Resolver.LookupTXT joins them, and whether the resolver validated the
// answer (the AD bit). "No such name" and "no TXT record" are an empty
// list and no error, validated or not. Any other answer code is an error.
func (d *DNSSEC) TXT(ctx context.Context, name string) ([]string, bool, error) {
	name = strings.TrimSuffix(name, ".") + "."
	q, id, err := dnssecQuery(name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, false, err
	}
	ans, err := d.ask(ctx, q)
	if err != nil {
		return nil, false, err
	}
	return parseTXT(ans, id, name)
}

// parseTXT reads a TXT answer to the query id for name.
func parseTXT(ans []byte, id uint16, name string) ([]string, bool, error) {
	var p dnsmessage.Parser
	h, err := p.Start(ans)
	if err != nil {
		return nil, false, err
	}
	if h.ID != id || !h.Response {
		return nil, false, errors.New("pipe: DNS answer does not match the query")
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, h.AuthenticData, nil
	default:
		return nil, false, fmt.Errorf("pipe: TXT lookup for %s: %v", name, h.RCode)
	}
	owners, err := askedFor(&p, name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, false, err
	}
	var out []string
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if rh.Type != dnsmessage.TypeTXT || !owners.has(rh.Name) {
			if err := owners.follow(&p, rh); err != nil {
				return nil, false, err
			}
			continue
		}
		r, err := p.TXTResource()
		if err != nil {
			return nil, false, err
		}
		out = append(out, strings.Join(r.TXT, ""))
	}
	return out, h.AuthenticData, nil
}

// parseSRV reads a validated SRV answer to the query id for name.
func parseSRV(ans []byte, id uint16, name string) ([]*net.SRV, error) {
	var p dnsmessage.Parser
	h, err := p.Start(ans)
	if err != nil {
		return nil, err
	}
	if h.ID != id || !h.Response {
		return nil, errors.New("pipe: DNS answer does not match the query")
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		if !h.AuthenticData {
			return nil, ErrInsecure
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("pipe: SRV lookup for %s: %v", name, h.RCode)
	}
	if !h.AuthenticData {
		return nil, ErrInsecure
	}
	owners, err := askedFor(&p, name, dnsmessage.TypeSRV)
	if err != nil {
		return nil, err
	}
	var out []*net.SRV
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, err
		}
		if rh.Type != dnsmessage.TypeSRV || !owners.has(rh.Name) {
			if err := owners.follow(&p, rh); err != nil {
				return nil, err
			}
			continue
		}
		r, err := p.SRVResource()
		if err != nil {
			return nil, err
		}
		out = append(out, &net.SRV{Target: r.Target.String(), Port: r.Port, Priority: r.Priority, Weight: r.Weight})
	}
	return out, nil
}

func tlsaQuery(name string) ([]byte, uint16, error) { return dnssecQuery(name, typeTLSA) }

// dnssecQuery builds a query with the DO bit set, so the resolver validates
// the answer and reports it with the AD bit.
func dnssecQuery(name string, qtype dnsmessage.Type) ([]byte, uint16, error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, 0, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, 0, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, 0, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, 0, err
	}
	var opt dnsmessage.ResourceHeader
	// DO bit (RFC 3225) asks for DNSSEC processing, 1232 bytes is the
	// UDP size the DNS flag day 2020 settled on.
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, true); err != nil {
		return nil, 0, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, 0, err
	}
	q, err := b.Finish()
	return q, id, err
}

func exchange(ctx context.Context, network, server string, q []byte) ([]byte, error) {
	var dl net.Dialer
	c, err := dl.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if network == "tcp" {
		msg := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(msg, uint16(len(q)))
		copy(msg[2:], q)
		if _, err := c.Write(msg); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		ans := make([]byte, binary.BigEndian.Uint16(l[:]))
		_, err := io.ReadFull(c, ans)
		return ans, err
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func peekHeader(ans []byte) (dnsmessage.Header, error) {
	var p dnsmessage.Parser
	return p.Start(ans)
}

func parseTLSA(ans []byte, id uint16, name string) ([]string, error) {
	var p dnsmessage.Parser
	h, err := p.Start(ans)
	if err != nil {
		return nil, err
	}
	if h.ID != id || !h.Response {
		return nil, errors.New("pipe: DNS answer does not match the query")
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		if !h.AuthenticData {
			return nil, ErrInsecure
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("pipe: TLSA lookup for %s: %v", name, h.RCode)
	}
	if !h.AuthenticData {
		return nil, ErrInsecure
	}
	owners, err := askedFor(&p, name, typeTLSA)
	if err != nil {
		return nil, err
	}
	var pins []string
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, err
		}
		if rh.Type != typeTLSA || !owners.has(rh.Name) {
			if err := owners.follow(&p, rh); err != nil {
				return nil, err
			}
			continue
		}
		r, err := p.UnknownResource()
		if err != nil {
			return nil, err
		}
		// usage 3 (DANE-EE), selector 1 (SPKI), matching type 1 (SHA-256).
		if len(r.Data) == 3+32 && r.Data[0] == 3 && r.Data[1] == 1 && r.Data[2] == 1 {
			pins = append(pins, "sha256/"+base64.StdEncoding.EncodeToString(r.Data[3:]))
		}
	}
	return pins, nil
}

// errWrongQuestion means the answer echoes another question than the one
// asked, so it is not the answer to this lookup.
var errWrongQuestion = errors.New("pipe: DNS answer is for another question")

// ownerNames are the names whose records answer the lookup: the name asked
// for and the targets of CNAME records that lead on from it.
type ownerNames map[string]bool

func (o ownerNames) has(n dnsmessage.Name) bool { return o[strings.ToLower(n.String())] }

// follow reads a record that is not an answer itself. A CNAME from a name
// that answers adds its target, any other record is skipped.
func (o ownerNames) follow(p *dnsmessage.Parser, rh dnsmessage.ResourceHeader) error {
	if rh.Type != dnsmessage.TypeCNAME || !o.has(rh.Name) {
		return p.SkipAnswer()
	}
	r, err := p.CNAMEResource()
	if err != nil {
		return err
	}
	o[strings.ToLower(r.CNAME.String())] = true
	return nil
}

// askedFor checks that the answer echoes exactly the one question that was
// sent (RFC 1035 section 4.1.2, RFC 5452 section 9.1) and returns the names
// whose records may answer it.
func askedFor(p *dnsmessage.Parser, name string, qtype dnsmessage.Type) (ownerNames, error) {
	want := strings.ToLower(strings.TrimSuffix(name, ".") + ".")
	q, err := p.Question()
	if err != nil {
		return nil, errWrongQuestion
	}
	if strings.ToLower(q.Name.String()) != want || q.Type != qtype || q.Class != dnsmessage.ClassINET {
		return nil, errWrongQuestion
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return nil, errWrongQuestion
	}
	return ownerNames{want: true}, nil
}
