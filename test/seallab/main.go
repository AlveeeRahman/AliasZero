// Lab helper for the sealed two-server test. Not part of the product.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/AlveeeRahman/AliasZero/internal/directsend"

	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/pipe"
)

func main() {
	var err error
	switch os.Args[1] {
	case "dns":
		err = dnsServe(os.Args[2], os.Args[3], os.Args[4])
	case "front":
		err = front(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	case "linesend":
		err = lineSend(os.Args[2:])
	case "seal":
		err = seal(os.Args[2:])
	case "signal":
		var b []byte
		if b, err = os.ReadFile(os.Args[2]); err == nil {
			fmt.Println(pipe.Signal(b))
		}
	case "dkimkey":
		var k crypto.Signer
		if k, err = directsend.LoadKey(os.Args[2]); err != nil {
			k, err = directsend.NewKey(os.Args[2])
		}
		if err == nil {
			var rec string
			rec, err = directsend.Record(k)
			fmt.Println(rec)
		}
	case "dkimsign":
		err = dkimSign(os.Args[2:])
	case "tlsa":
		var id *line.Identity
		if id, err = line.LoadKeyFile(os.Args[2]); err == nil {
			fmt.Println(strings.TrimPrefix(pipe.TLSARecord(id.Pin), "3 1 1 "))
			fmt.Println(id.Pin)
		}
	default:
		err = fmt.Errorf("unknown command %s", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "seallab:", err)
		os.Exit(1)
	}
}

type rec struct {
	typ  dnsmessage.Type
	body dnsmessage.ResourceBody
}

// zone file: "name TYPE data". Control file, read on every query:
// "drop NAME" (no answer), "servfail NAME", "insecure NAME" (no AD bit),
// "nx NAME" (NXDOMAIN). NAME "*" matches every name.
func loadZone(path string) (map[string][]rec, error) {
	z := map[string][]rec{}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		n := strings.ToLower(strings.TrimSuffix(fs[0], ".")) + "."
		switch fs[1] {
		case "A":
			z[n] = append(z[n], rec{dnsmessage.TypeA, &dnsmessage.AResource{A: netip.MustParseAddr(fs[2]).As4()}})
		case "TXT":
			v := strings.Trim(strings.Join(fs[2:], " "), `"`)
			var parts []string
			for len(v) > 255 {
				parts, v = append(parts, v[:255]), v[255:]
			}
			z[n] = append(z[n], rec{dnsmessage.TypeTXT, &dnsmessage.TXTResource{TXT: append(parts, v)}})
		case "SRV":
			p, _ := strconv.ParseUint(fs[2], 10, 16)
			w, _ := strconv.ParseUint(fs[3], 10, 16)
			port, _ := strconv.ParseUint(fs[4], 10, 16)
			t := strings.TrimSuffix(fs[5], ".") + "."
			z[n] = append(z[n], rec{dnsmessage.TypeSRV, &dnsmessage.SRVResource{Priority: uint16(p), Weight: uint16(w), Port: uint16(port), Target: dnsmessage.MustNewName(t)}})
		case "TLSA":
			u, _ := strconv.ParseUint(fs[2], 10, 8)
			s, _ := strconv.ParseUint(fs[3], 10, 8)
			m, _ := strconv.ParseUint(fs[4], 10, 8)
			h, err := hex.DecodeString(fs[5])
			if err != nil {
				return nil, err
			}
			z[n] = append(z[n], rec{52, &dnsmessage.UnknownResource{Type: 52, Data: append([]byte{byte(u), byte(s), byte(m)}, h...)}})
		case "NONE":
			z[n] = append(z[n], rec{})
		}
	}
	return z, nil
}

func control(path string) map[string]string {
	m := map[string]string{}
	b, _ := os.ReadFile(path)
	for _, l := range strings.Split(string(b), "\n") {
		fs := strings.Fields(l)
		if len(fs) == 2 {
			m[strings.ToLower(strings.TrimSuffix(fs[1], "."))+"."] = fs[0]
		}
	}
	return m
}

func dnsServe(addr, zonePath, ctlPath string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var l [2]byte
				if _, err := c.Read(l[:]); err != nil {
					return
				}
				q := make([]byte, int(l[0])<<8|int(l[1]))
				if _, err := ioReadFull(c, q); err != nil {
					return
				}
				a := answer(q, zonePath, ctlPath)
				if a == nil {
					time.Sleep(9 * time.Second)
					return
				}
				c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
			}(c)
		}
	}()
	buf := make([]byte, 4096)
	var mu sync.Mutex
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			a := answer(q, zonePath, ctlPath)
			if a == nil {
				return
			}
			mu.Lock()
			pc.WriteTo(a, from)
			mu.Unlock()
		}()
	}
}

func ioReadFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func match(ctl map[string]string, name string) string {
	if v, ok := ctl[name]; ok {
		return v
	}
	return ctl["*."]
}

func answer(q []byte, zonePath, ctlPath string) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return nil
	}
	p.SkipAllAnswers()
	p.SkipAllAuthorities()
	var opt *dnsmessage.OPTResource
	for {
		ah, err := p.AdditionalHeader()
		if err != nil {
			break
		}
		if ah.Type == dnsmessage.TypeOPT {
			o, err := p.OPTResource()
			if err == nil {
				opt = &o
			}
		} else {
			p.SkipAdditional()
		}
	}
	qn := strings.ToLower(qs[0].Name.String())
	ctl := control(ctlPath)
	act := match(ctl, qn)
	if act == "drop" {
		fmt.Fprintf(os.Stderr, "%s drop %s %v\n", time.Now().Format(time.TimeOnly), qn, qs[0].Type)
		return nil
	}
	zone, _ := loadZone(zonePath)
	rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	if act != "insecure" {
		rh.AuthenticData = true
	}
	recs, known := zone[qn]
	switch {
	case act == "servfail":
		rh.RCode = dnsmessage.RCodeServerFailure
		rh.AuthenticData = false
	case act == "nx" || !known:
		rh.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	b.StartQuestions()
	b.Question(qs[0])
	b.StartAnswers()
	if rh.RCode == dnsmessage.RCodeSuccess {
		for _, r := range recs {
			if r.body == nil || r.typ != qs[0].Type {
				continue
			}
			rr := dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: 60}
			switch v := r.body.(type) {
			case *dnsmessage.AResource:
				b.AResource(rr, *v)
			case *dnsmessage.TXTResource:
				if err := b.TXTResource(rr, *v); err != nil {
					fmt.Fprintln(os.Stderr, "txt:", err)
				}
			case *dnsmessage.SRVResource:
				b.SRVResource(rr, *v)
			case *dnsmessage.UnknownResource:
				rr.Type = 52
				b.UnknownResource(rr, *v)
			}
		}
	}
	b.StartAdditionals()
	if opt != nil {
		var rr dnsmessage.ResourceHeader
		rr.SetEDNS0(1232, dnsmessage.RCodeSuccess, true)
		b.OPTResource(rr, dnsmessage.OPTResource{})
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	fmt.Fprintf(os.Stderr, "%s %s %s %v ad=%v rcode=%v\n", time.Now().Format(time.TimeOnly), act, qn, qs[0].Type, rh.AuthenticData, rh.RCode)
	return out
}

func front(addr, cert, key, backend string) error {
	u, err := url.Parse(backend)
	if err != nil {
		return err
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	d := rp.Director
	rp.Director = func(r *http.Request) {
		host := r.Host
		d(r)
		r.Host = host
	}
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	s := &http.Server{Addr: addr, Handler: rp, TLSConfig: &tls.Config{Certificates: []tls.Certificate{c}}}
	return s.ListenAndServeTLS("", "")
}

// linesend KEYFILE ADDR PIN DOMAIN FROM RCPT FILE
func lineSend(a []string) error {
	id, err := line.LoadKeyFile(a[0])
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(a[6])
	if err != nil {
		return err
	}
	c := &line.Client{Identity: id, RequirePQ: true}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = c.Deliver(ctx, line.Target{Domain: a[3], Pin: a[2], Addr: a[1]}, line.Envelope{From: a[4], Rcpt: a[5], Raw: raw})
	if err != nil {
		fmt.Println("refused:", err)
		return nil
	}
	fmt.Println("accepted")
	return nil
}

// seal POLICYFILE FROM RCPT IN OUT [LINEKEY]
func seal(a []string) error {
	b, err := os.ReadFile(a[0])
	if err != nil {
		return err
	}
	p, err := pipe.ParsePolicy(b)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(a[3])
	if err != nil {
		return err
	}
	var signer = (*line.Identity)(nil)
	if len(a) > 5 {
		if signer, err = line.LoadKeyFile(a[5]); err != nil {
			return err
		}
	}
	sp := p.SealKeyAt(time.Now())
	if sp == nil {
		return fmt.Errorf("no sealing key in the policy")
	}
	var out []byte
	if signer != nil {
		out, err = pipe.Seal(sp, a[1], a[2], raw, signer.Key, time.Now())
	} else {
		out, err = pipe.Seal(sp, a[1], a[2], raw, nil, time.Now())
	}
	if err != nil {
		return err
	}
	return os.WriteFile(a[4], out, 0o644)
}

// dkimsign KEY DOMAIN SELECTOR IN OUT
func dkimSign(a []string) error {
	k, err := directsend.LoadKey(a[0])
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(a[3])
	if err != nil {
		return err
	}
	var out bytes.Buffer
	o := &dkim.SignOptions{Domain: a[1], Selector: a[2], Signer: k,
		HeaderKeys: []string{"From", "To", "Cc", "Subject", "Date", "Message-ID", "In-Reply-To", "References", "MIME-Version", "Content-Type"}}
	if err := dkim.Sign(&out, bytes.NewReader(raw), o); err != nil {
		return err
	}
	return os.WriteFile(a[4], out.Bytes(), 0o644)
}
