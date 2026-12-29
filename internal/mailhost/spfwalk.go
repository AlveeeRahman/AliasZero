package mailhost

import (
	"cmp"
	"context"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ipResolver is the address lookup net.Resolver has. The SPF walk uses it,
// when the resolver offers it, to count the addresses an a or mx term with
// a short prefix covers.
type ipResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// spfLookupLimit is RFC 7208 section 4.6.4's limit on the terms that make
// DNS lookups (include, a, mx, ptr, exists and redirect) in one evaluation,
// includes and redirects counted with their own terms. A receiver that
// needs more stops with a permanent error, so SPF passes for nobody.
const spfLookupLimit = 10

// spfMaxMX is RFC 7208 section 4.6.4's limit on the MX hosts one mx term
// looks up.
const spfMaxMX = 10

// spfVoidLimit is RFC 7208 section 4.6.4's limit on "void lookups": terms
// whose DNS query gets an empty answer or "no such name". A receiver that
// meets a third stops with a permanent error.
const spfVoidLimit = 2

// The SPF walk refuses a record that lets more addresses pass than these:
// wider than an IPv4 /8 or an IPv6 /32. No sender needs that much of the
// internet, and a record that allows it lets strangers' servers send as
// the domain (with spf=pass and so dmarc=pass at the receiver).
var (
	spfMaxV4 = new(big.Int).Lsh(big.NewInt(1), 32-8)
	spfMaxV6 = new(big.Int).Lsh(big.NewInt(1), 128-32)
)

// spfWalk follows an SPF record the way a receiver evaluates it (RFC 7208
// section 4.6), through include: and redirect=, and adds up the addresses
// its pass terms cover. It never looks at a sending address: it asks how
// many could pass at all. A term after an "all" is never reached (section
// 5.1), and redirect= is used only when the record has no all (section
// 6.1), so neither adds anything. Terms with a -, ~ or ? qualifier never
// make mail pass, and are not taken away from the count, so the count is
// an upper bound.
type spfWalk struct {
	ctx     context.Context
	r       Resolver
	lookups int
	voids   int            // terms whose lookup got no answer (void lookups)
	ranges  []netip.Prefix // ip4: and ip6: pass ranges, and those of a and mx hosts found
	extraV4 *big.Int       // a and mx terms whose hosts weren't looked up, one host each
	extraV6 *big.Int
	path    []string // the domains being walked, to find a loop
	failed  bool     // a lookup failed, so the result proves nothing
}

// spfProblem is why the walk refused a record, in words for the customer.
type spfProblem string

// checkSPFReach walks the domain's SPF record and returns why it must be
// refused, or "" when it passes. inconclusive is set when a lookup failed.
func checkSPFReach(ctx context.Context, r Resolver, domain, record string) (problem string, inconclusive bool) {
	w := &spfWalk{ctx: ctx, r: r, extraV4: new(big.Int), extraV6: new(big.Int)}
	p := w.walk(domain, record, true)
	if w.failed {
		return "", true
	}
	if p != "" {
		return string(p), false
	}
	v4, v6 := w.size()
	if v4.Cmp(spfMaxV4) > 0 || v6.Cmp(spfMaxV6) > 0 {
		return "The record, with the records it includes, lets a large share of the internet's addresses send as the domain, so strangers' servers pass SPF. List only the servers that send your mail.", false
	}
	return "", false
}

func (w *spfWalk) lookup(term string) spfProblem {
	w.lookups++
	if w.lookups > spfLookupLimit {
		return spfProblem("The record needs more than " + strconv.Itoa(spfLookupLimit) + " DNS lookups (counting " + term + " and the records it includes). Receivers stop at " + strconv.Itoa(spfLookupLimit) + " and then treat the record as broken (RFC 7208, section 4.6.4). Use fewer include, a and mx terms.")
	}
	return ""
}

// void counts a term whose DNS lookup got no answer.
func (w *spfWalk) void(term string) spfProblem {
	w.voids++
	if w.voids > spfVoidLimit {
		return spfProblem("The record's " + term + " and other terms before it (counting the records it includes) name things DNS has no answer for, more than " + strconv.Itoa(spfVoidLimit) + " times. Receivers stop after " + strconv.Itoa(spfVoidLimit) + " and then treat the record as broken (RFC 7208, section 4.6.4). Remove the terms whose names don't exist.")
	}
	return ""
}

// walk adds the pass terms of record, published at domain, to w. pass is
// false inside an include or redirect whose result can't make mail pass,
// where the terms are still followed for their lookups and errors.
func (w *spfWalk) walk(domain, record string, pass bool) spfProblem {
	for _, d := range w.path {
		if d == domain {
			return spfProblem("The record includes itself through " + domain + ". Receivers treat that as an error.")
		}
	}
	w.path = append(w.path, domain)
	defer func() { w.path = w.path[:len(w.path)-1] }()
	redirect := ""
	terms := strings.Fields(strings.ToLower(record))[1:]
	for _, term := range terms {
		if strings.Contains(term, "%") {
			return spfProblem("The record's " + term + " uses a macro, which the panel can't check because it changes with each message. Use plain names and address ranges.")
		}
		if spfModifier(term) {
			if v, ok := strings.CutPrefix(term, "redirect="); ok {
				redirect = strings.TrimSuffix(v, ".")
			}
			continue // exp= and unknown modifiers change no result (section 6)
		}
		q, mech := spfQualifier(term)
		name, arg, _ := strings.Cut(mech, ":")
		if i := strings.IndexByte(name, '/'); i >= 0 {
			name, arg = name[:i], "/"+name[i+1:]+arg
		}
		adds := pass && q == '+'
		switch name {
		case "all":
			if adds {
				w.ranges = append(w.ranges, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
			}
			return "" // nothing after all is reached, and redirect= is ignored
		case "ip4", "ip6":
			p, ok := spfRange(name, arg)
			if !ok {
				return spfProblem("The record's " + term + " is not a valid address range, so receivers treat the record as broken.")
			}
			if adds {
				w.ranges = append(w.ranges, p)
			}
		case "include":
			if p := w.lookup(term); p != "" {
				return p
			}
			target := strings.TrimSuffix(arg, ".")
			if target == "" {
				return spfProblem("The record's " + term + " names no domain, so receivers treat the record as broken.")
			}
			rec, p := w.record(target, term)
			if p != "" || w.failed {
				return p
			}
			// include matches only when the included record passes (RFC
			// 7208 section 5.2), so its pass terms count as this term's.
			if p := w.walk(target, rec, adds); p != "" {
				return p
			}
		case "a", "mx":
			if p := w.lookup(term); p != "" {
				return p
			}
			host, suffix := arg, ""
			if i := strings.IndexByte(arg, '/'); i >= 0 {
				host, suffix = arg[:i], arg[i:]
			}
			if host = strings.TrimSuffix(host, "."); host == "" {
				host = domain
			}
			v4len, v6len, ok := spfDualCIDR(suffix)
			if !ok {
				return spfProblem("The record's " + term + " has an address range length receivers can't read, so they treat the record as broken.")
			}
			if p := w.hosts(name, host, v4len, v6len, adds, term); p != "" || w.failed {
				return p
			}
		case "ptr":
			// RFC 7208 section 5.5: ptr SHOULD NOT be used. It is slow, it
			// puts load on the sender's reverse DNS, and receivers may skip
			// it, so whether it matches differs between receivers.
			return spfProblem("The record has " + term + ". SPF says not to use ptr (RFC 7208, section 5.5): it is slow and receivers may skip it. List the servers with ip4:, ip6:, a or mx instead.")
		case "exists":
			if p := w.lookup(term); p != "" {
				return p
			}
			if adds {
				return spfProblem("The record's " + term + " lets any server pass whose test name resolves, which the panel can't check, and a name that always resolves lets every server send. Use plain names and address ranges.")
			}
			if p := w.existsVoid(strings.TrimSuffix(arg, "."), term); p != "" || w.failed {
				return p
			}
		default:
			return spfProblem("The record has " + term + ", which is not an SPF term, so receivers treat the record as broken (RFC 7208, section 4.6.1).")
		}
	}
	if redirect == "" {
		return ""
	}
	if !validDomainSpec(redirect) {
		return spfProblem("The record's redirect= names no domain, so receivers treat the record as broken.")
	}
	if p := w.lookup("redirect=" + redirect); p != "" {
		return p
	}
	rec, p := w.record(redirect, "redirect="+redirect)
	if p != "" || w.failed {
		return p
	}
	return w.walk(redirect, rec, pass)
}

// record fetches the one SPF record at name, for an include or redirect.
func (w *spfWalk) record(name, term string) (string, spfProblem) {
	txts, err := w.r.LookupTXT(w.ctx, name)
	if err != nil && !isNotFound(err) {
		w.failed = true
		return "", ""
	}
	var spf []string
	for _, t := range txts {
		if f := strings.Fields(strings.ToLower(t)); len(f) > 0 && f[0] == "v=spf1" {
			spf = append(spf, t)
		}
	}
	switch len(spf) {
	case 1:
		return spf[0], ""
	case 0:
		return "", spfProblem("The record's " + term + " points to a name with no SPF record. Receivers then treat the whole record as broken (RFC 7208, section 5.2), so SPF passes for nobody.")
	}
	return "", spfProblem("The record's " + term + " points to a name with more than one SPF record. Receivers then treat the whole record as broken (RFC 7208, section 4.5).")
}

// hosts looks up the hosts of an a or mx term, counts the term as a void
// lookup when DNS has no answer for it, and, when the term can make mail
// pass (adds), counts the addresses it covers with these prefix lengths.
// Without an address lookup it counts one host for each family. A family
// with no address found still counts as one host: the term is meant for
// whatever address the name gets, and a name can get one at any time
// without the SPF record changing, so a/0 is refused even before the
// domain has an A record.
func (w *spfWalk) hosts(mech, host string, v4len, v6len int, adds bool, term string) spfProblem {
	one := func(v4, v6 bool) {
		if !adds {
			return
		}
		if v4 {
			w.extraV4.Add(w.extraV4, new(big.Int).Lsh(big.NewInt(1), uint(32-v4len)))
		}
		if v6 {
			w.extraV6.Add(w.extraV6, new(big.Int).Lsh(big.NewInt(1), uint(128-v6len)))
		}
	}
	names := []string{host}
	if mech == "mx" {
		mxs, err := w.r.LookupMX(w.ctx, host)
		if err != nil && !isNotFound(err) {
			w.failed = true
			return ""
		}
		if len(mxs) == 0 {
			if p := w.void(term); p != "" {
				return p
			}
		}
		names = names[:0]
		for i, m := range mxs {
			if i == spfMaxMX {
				break
			}
			names = append(names, strings.TrimSuffix(m.Host, "."))
		}
	}
	ir, ok := w.r.(ipResolver)
	if !ok {
		one(true, true)
		return ""
	}
	found4, found6 := false, false
	for _, n := range names {
		addrs, err := ir.LookupNetIP(w.ctx, "ip", n)
		if err != nil && !isNotFound(err) {
			w.failed = true
			return ""
		}
		for _, a := range addrs {
			a = a.Unmap()
			bits := v6len
			if a.Is4() {
				bits, found4 = v4len, true
			} else {
				found6 = true
			}
			if adds {
				if p, err := a.Prefix(bits); err == nil {
					w.ranges = append(w.ranges, p)
				}
			}
		}
	}
	if mech == "a" && !found4 && !found6 {
		if p := w.void(term); p != "" {
			return p
		}
	}
	one(!found4, !found6)
	return ""
}

// existsVoid looks up the A record an exists term tests (RFC 7208 section
// 5.7) and counts the term as a void lookup when there is none.
func (w *spfWalk) existsVoid(name, term string) spfProblem {
	ir, ok := w.r.(ipResolver)
	if !ok || name == "" {
		return ""
	}
	addrs, err := ir.LookupNetIP(w.ctx, "ip4", name)
	if err != nil && !isNotFound(err) {
		w.failed = true
		return ""
	}
	if len(addrs) == 0 {
		return w.void(term)
	}
	return ""
}

// size adds up the addresses the walk found, each counted once. Two CIDR
// ranges are either disjoint or one holds the other, so after sorting by
// address, and by prefix length for one address, a range is held by
// another exactly when the last range counted holds it. Sorting keeps a
// record with thousands of ranges cheap to check.
func (w *spfWalk) size() (v4, v6 *big.Int) {
	v4, v6 = new(big.Int).Set(w.extraV4), new(big.Int).Set(w.extraV6)
	rs := slices.Clone(w.ranges)
	slices.SortFunc(rs, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	var last netip.Prefix
	for _, p := range rs {
		if last.IsValid() && last.Addr().BitLen() == p.Addr().BitLen() && last.Bits() <= p.Bits() && last.Contains(p.Addr()) {
			continue
		}
		last = p
		n := new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))
		if p.Addr().Is4() {
			v4.Add(v4, n)
		} else {
			v6.Add(v6, n)
		}
	}
	return v4, v6
}

// spfRange reads the value of an ip4: or ip6: term, an address with an
// optional prefix length (RFC 7208 section 5.6).
func spfRange(mech, v string) (netip.Prefix, bool) {
	if !strings.Contains(v, "/") {
		if mech == "ip4" {
			v += "/32"
		} else {
			v += "/128"
		}
	}
	p, err := netip.ParsePrefix(v)
	if err != nil || (mech == "ip4") != p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// spfDualCIDR reads what follows an a or mx term's domain: nothing, "/n",
// "/n//m" or "//m" (RFC 7208 section 5.6, dual-cidr-length).
func spfDualCIDR(s string) (v4, v6 int, ok bool) {
	v4, v6 = 32, 128
	if s == "" {
		return v4, v6, true
	}
	four, six, two := s, "", false
	if i := strings.Index(s, "//"); i >= 0 {
		four, six, two = s[:i], s[i+2:], true
	}
	num := func(t string, max int) (int, bool) {
		n, err := strconv.Atoi(t)
		return n, err == nil && n >= 0 && n <= max && t[0] >= '0' && t[0] <= '9'
	}
	if four != "" {
		if four[0] != '/' || len(four) < 2 {
			return 0, 0, false
		}
		if v4, ok = num(four[1:], 32); !ok {
			return 0, 0, false
		}
	}
	if two {
		if six == "" {
			return 0, 0, false
		}
		if v6, ok = num(six, 128); !ok {
			return 0, 0, false
		}
	}
	return v4, v6, true
}

// validDomainSpec reports whether a redirect= value names something.
func validDomainSpec(s string) bool { return s != "" && s != "." }

var _ ipResolver = (*net.Resolver)(nil)
