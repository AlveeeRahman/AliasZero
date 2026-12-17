package relay

import (
	"context"
	"net/mail"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// directory is what the database adds to the settings: domains and support
// addresses added with aliaszero domains and aliaszero addresses while the
// service runs. rev is the store's revision it was read at.
type directory struct {
	loaded  bool
	rev     int64
	domains []string
	addrs   []store.SupportAddress
}

// refresh reads the directory again when the database says it changed. It
// costs one small read when nothing changed. A failed read keeps the last
// directory, so a busy database never drops a domain.
func (r *Relay) refresh(ctx context.Context) {
	if r.store == nil {
		return
	}
	rev, err := r.store.DirectoryRev(ctx)
	if err != nil {
		r.log.Warn("directory revision", "err", err)
		return
	}
	r.dirMu.Lock()
	same := r.dir.loaded && r.dir.rev == rev
	r.dirMu.Unlock()
	if same {
		return
	}
	d := directory{loaded: true, rev: rev}
	if d.domains, err = r.store.Domains(ctx); err == nil {
		d.addrs, err = r.store.SupportAddresses(ctx)
	}
	if err != nil {
		r.log.Warn("directory", "err", err)
		return
	}
	r.dirMu.Lock()
	newer := r.dir.loaded && r.dir.rev > rev // another message read a later change first
	if !newer {
		r.dir = d
	}
	r.dirMu.Unlock()
	if newer {
		return
	}
	r.log.Info("directory loaded", "domains", len(d.domains), "addresses", len(d.addrs))
}

func (r *Relay) directory() directory {
	r.dirMu.Lock()
	defer r.dirMu.Unlock()
	return r.dir
}

// domains lists every domain the relay answers for, Domain first, then the
// ones in the settings, then the ones added in the database.
func (r *Relay) domains() []string {
	out := []string{strings.ToLower(r.cfg.Domain)}
	seen := map[string]bool{out[0]: true}
	for _, d := range append(append([]string(nil), r.cfg.MoreDomains...), r.directory().domains...) {
		if d = strings.ToLower(d); d != "" && !seen[d] {
			seen[d] = true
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

// added is the support addresses from the database that count: on one of
// the relay's domains and not already in the settings, which win.
func (r *Relay) added() []store.SupportAddress {
	var out []store.SupportAddress
	for _, a := range r.directory().addrs {
		_, dom, ok := strings.Cut(a.Addr, "@")
		if !ok || !r.ourDomain(dom) || r.inSettings(a.Addr) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (r *Relay) inSettings(addr string) bool {
	for _, a := range r.cfg.Aliases {
		if strings.EqualFold(a.Address, addr) {
			return true
		}
	}
	return false
}

// aliases is every support address: the settings' first, in their order,
// then the database's.
func (r *Relay) aliases() []*mail.Address {
	out := append([]*mail.Address(nil), r.cfg.Aliases...)
	for _, a := range r.added() {
		out = append(out, &mail.Address{Name: a.Name, Address: a.Addr})
	}
	return out
}

// inboxes is every support address with mailboxes of its own.
func (r *Relay) inboxes() []Inbox {
	out := append([]Inbox(nil), r.cfg.Inboxes...)
	for _, a := range r.added() {
		if len(a.Owners) > 0 {
			out = append(out, Inbox{Alias: a.Addr, Owners: a.Owners})
		}
	}
	return out
}

// Domains is every domain the relay answers for now, the main one first.
func (r *Relay) Domains(ctx context.Context) []string {
	r.refresh(ctx)
	return r.domains()
}

// SupportAddresses is every support address the relay answers for now.
func (r *Relay) SupportAddresses(ctx context.Context) []*mail.Address {
	r.refresh(ctx)
	return r.aliases()
}
