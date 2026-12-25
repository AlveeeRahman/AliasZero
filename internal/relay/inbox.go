package relay

import (
	"net/mail"
	"strings"
)

// Inbox gives one support address a mailbox of its own. Customer mail to
// Alias is forwarded to Owners[0], and only the mailboxes in Owners may
// answer as Alias or start a conversation from it. A support address with no
// Inbox uses ForwardTo and Owners, as every address did before inboxes.
type Inbox struct {
	Alias  string   // the support address, lower case
	Owners []string // owner mailboxes, lower case; the first gets the forwards
}

// group is the set of mailboxes that handles one support address: where its
// customer mail goes and who may answer as it. key is the same for addresses
// that share their mailboxes, and "" for the shared ForwardTo and Owners.
type group struct {
	key       string
	forwardTo string
	owners    []string
}

func (g group) has(addr string) bool {
	addr = strings.ToLower(addr)
	for _, o := range g.owners {
		if addr == o {
			return true
		}
	}
	return false
}

// hasASCII is has with both domains compared in their ASCII (A-label)
// form, for an address a mail provider reports, which may write the domain
// in either form.
func (g group) hasASCII(addr string) bool {
	addr = asciiAddr(addr)
	for _, o := range g.owners {
		if addr == asciiAddr(o) {
			return true
		}
	}
	return false
}

// groupFor is the group of one support address.
func (r *Relay) groupFor(alias string) group {
	alias = strings.ToLower(alias)
	for _, in := range r.inboxes() {
		if in.Alias == alias && len(in.Owners) > 0 {
			return group{key: "inbox " + strings.Join(in.Owners, ","), forwardTo: in.Owners[0], owners: in.Owners}
		}
	}
	return group{forwardTo: r.cfg.ForwardTo, owners: r.cfg.Owners}
}

// aliasFor is the support address an owner mailbox writes as when it starts a
// conversation at domain: the first one on that domain in Aliases whose group
// lists the mailbox. Nil means the mailbox answers for none there.
func (r *Relay) aliasFor(owner, domain string) *mail.Address {
	for _, a := range r.aliases() {
		if r.domainOf(a.Address) == strings.ToLower(domain) && r.groupFor(a.Address).has(owner) {
			return a
		}
	}
	return nil
}

// aliasLocals is the local part of every support address on domain, the
// names a start address there can choose from.
func (r *Relay) aliasLocals(domain string) map[string]bool {
	out := map[string]bool{}
	for _, a := range r.aliases() {
		if local, dom, ok := strings.Cut(strings.ToLower(a.Address), "@"); ok && dom == strings.ToLower(domain) {
			out[local] = true
		}
	}
	return out
}

// aliasByLocal is the support address on domain with this local part, or
// nil.
func (r *Relay) aliasByLocal(local, domain string) *mail.Address {
	for _, a := range r.aliases() {
		if strings.EqualFold(a.Address, local+"@"+domain) {
			return a
		}
	}
	return nil
}

// allOwners is every mailbox allowed to answer as some support address.
func (r *Relay) allOwners() []string {
	return unique(r.cfg.Owners, inboxOwners(r.inboxes()))
}

// privateAddresses is every mailbox of the owner's that the relay knows:
// the owners and every forward address. None of them may reach a customer.
func (r *Relay) privateAddresses() []string {
	return unique(r.allOwners(), []string{r.cfg.ForwardTo})
}

func inboxOwners(inboxes []Inbox) []string {
	var out []string
	for _, in := range inboxes {
		out = append(out, in.Owners...)
	}
	return out
}

// unique joins lists in order, without empty or repeated entries.
func unique(lists ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lists {
		for _, v := range l {
			if v = strings.ToLower(v); v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// aliasAddress is the address part of a stored alias such as
// "Example Support" <support@example.com>.
func aliasAddress(stored string) string {
	if a, err := mail.ParseAddress(stored); err == nil {
		return a.Address
	}
	return stored
}
