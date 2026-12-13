package relay

import "strings"

// domains lists every domain the relay answers for, Domain first.
func (r *Relay) domains() []string {
	out := []string{strings.ToLower(r.cfg.Domain)}
	for _, d := range r.cfg.MoreDomains {
		if d = strings.ToLower(d); d != "" && d != out[0] {
			out = append(out, d)
		}
	}
	return out
}

// ourDomain reports whether d is one of the relay's domains.
func (r *Relay) ourDomain(d string) bool {
	d = strings.ToLower(d)
	for _, o := range r.domains() {
		if d == o {
			return true
		}
	}
	return false
}

// domainOf is the domain of one of the relay's addresses, such as a support
// address. Anything else gives the main domain, so mail never names a domain
// the relay doesn't answer for.
func (r *Relay) domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 && r.ourDomain(addr[i+1:]) {
		return strings.ToLower(addr[i+1:])
	}
	return strings.ToLower(r.cfg.Domain)
}
