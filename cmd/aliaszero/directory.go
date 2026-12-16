package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// The directory commands add and remove domains and support addresses in
// the database. The running service reads them before each message, so a
// change needs no restart. Entries in the settings file always win and can
// only be changed there.

// liveDirectory is the settings' domains and support addresses joined with
// the database's, as the running service sees them.
type liveDirectory struct {
	domains   []string // settings first
	fromDB    map[string]bool
	addrs     []store.SupportAddress // database addresses on a served domain, not in the settings
	allDBAddr []store.SupportAddress
}

func readDirectory(ctx context.Context, cfg config.Config, st *store.Store) (liveDirectory, error) {
	d := liveDirectory{fromDB: map[string]bool{}}
	d.domains = append(d.domains, cfg.Domains()...)
	extra, err := st.Domains(ctx)
	if err != nil {
		return d, err
	}
	for _, dom := range extra {
		if !slices.Contains(d.domains, dom) {
			d.domains = append(d.domains, dom)
			d.fromDB[dom] = true
		}
	}
	if d.allDBAddr, err = st.SupportAddresses(ctx); err != nil {
		return d, err
	}
	for _, a := range d.allDBAddr {
		_, dom, _ := strings.Cut(a.Addr, "@")
		if slices.Contains(d.domains, dom) && !inSettings(cfg, a.Addr) {
			d.addrs = append(d.addrs, a)
		}
	}
	return d, nil
}

func inSettings(cfg config.Config, addr string) bool {
	for _, a := range cfg.Aliases {
		if strings.EqualFold(a.Address, addr) {
			return true
		}
	}
	return false
}

func (d liveDirectory) onOurDomain(addr string) bool {
	i := strings.LastIndexByte(addr, '@')
	return i >= 0 && slices.Contains(d.domains, strings.ToLower(addr[i+1:]))
}

// supportAddressList is every support address, the settings' first.
func (d liveDirectory) supportAddressList(cfg config.Config) []string {
	var out []string
	for _, a := range cfg.Aliases {
		out = append(out, strings.ToLower(a.Address))
	}
	for _, a := range d.addrs {
		out = append(out, a.Addr)
	}
	return out
}

// mailboxes is every personal mailbox the install forwards to, with the
// group it answers for, so a new entry can't make a mailbox answer for two.
func (d liveDirectory) mailboxes(cfg config.Config, skip string) map[string]string {
	group := map[string]string{}
	for _, o := range cfg.Owners {
		group[o] = "ALIASZERO_OWNERS"
	}
	if cfg.ForwardTo != "" {
		group[cfg.ForwardTo] = "ALIASZERO_OWNERS"
	}
	for _, in := range cfg.Inboxes {
		for _, o := range in.Owners {
			group[o] = "the ALIASZERO_ALIAS_INBOXES list " + strings.Join(in.Owners, ",")
		}
	}
	for _, a := range d.allDBAddr {
		if a.Addr == skip {
			continue
		}
		for _, o := range a.Owners {
			if _, ok := group[o]; !ok {
				group[o] = "the mailboxes " + strings.Join(a.Owners, ",")
			}
		}
	}
	return group
}

func domainsCmd(ctx context.Context, cfg config.Config, st *store.Store, rest []string, out io.Writer) error {
	d, err := readDirectory(ctx, cfg, st)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DOMAIN\tFROM")
		for _, dom := range d.domains {
			fmt.Fprintf(tw, "%s\t%s\n", dom, plural(d.fromDB[dom], "database", "settings file"))
		}
		return tw.Flush()
	}
	if len(rest) != 2 || (rest[0] != "add" && rest[0] != "remove") {
		return errors.New("usage: aliaszero domains [add|remove DOMAIN]")
	}
	dom := strings.ToLower(strings.TrimSpace(rest[1]))
	if slices.Contains(cfg.Domains(), dom) {
		if rest[0] == "add" {
			return fmt.Errorf("%s is already in the settings file", dom)
		}
		return fmt.Errorf("%s is in the settings file (ALIASZERO_DOMAIN or ALIASZERO_MORE_DOMAINS). Remove it there and restart the service", dom)
	}
	if rest[0] == "remove" {
		ok, err := st.RemoveDomain(ctx, dom)
		switch {
		case errors.Is(err, store.ErrInUse):
			return fmt.Errorf("%s still has support addresses, remove them first with: aliaszero addresses remove ADDRESS", dom)
		case err != nil:
			return err
		case !ok:
			return fmt.Errorf("%s is not in the database, see aliaszero domains", dom)
		}
		fmt.Fprintf(out, "removed %s. The running service stops answering for it with the next message. Remove its Email Routing rule in Cloudflare too\n", dom)
		return nil
	}
	if !config.DomainName(dom) {
		return fmt.Errorf("%q is not a domain such as example.org", rest[1])
	}
	if _, self := cfg.LinePeers[dom]; self {
		return fmt.Errorf("ALIASZERO_LINE_PEERS lists %s, so serving it here would loop", dom)
	}
	for box := range d.mailboxes(cfg, "") {
		if strings.HasSuffix(box, "@"+dom) {
			return fmt.Errorf("the mailbox %s is on %s, so forwarding to it would loop", box, dom)
		}
	}
	ok, err := st.AddDomain(ctx, dom)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s is already in the database", dom)
	}
	fmt.Fprintf(out, "added %s. The running service answers for it from the next message, no restart needed.\n", dom)
	fmt.Fprintf(out, "Mail only reaches it once its MX points to Cloudflare Email Routing and a catch-all rule sends it to the Worker, see docs/SETUP.md. Then add a support address with: aliaszero addresses add \"Support <support@%s>\"\n", dom)
	return nil
}

func addressesCmd(ctx context.Context, cfg config.Config, st *store.Store, rest []string, out io.Writer) error {
	usage := errors.New(`usage: aliaszero addresses [add "Name <address>" [--owners a@x,b@y] | remove ADDRESS]`)
	d, err := readDirectory(ctx, cfg, st)
	if err != nil {
		return err
	}
	switch {
	case len(rest) == 2 && rest[0] == "remove":
		addr := strings.ToLower(strings.TrimSpace(rest[1]))
		if inSettings(cfg, addr) {
			return fmt.Errorf("%s is in ALIASZERO_ALIASES. Remove it there and restart the service", addr)
		}
		ok, err := st.RemoveSupportAddress(ctx, addr)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s is not in the database, see aliaszero addresses", addr)
		}
		fmt.Fprintf(out, "removed %s. New mail to it is refused from the next message. Conversations already started stay in aliaszero threads\n", addr)
		return nil
	case len(rest) >= 2 && rest[0] == "add":
	default:
		return usage
	}
	var owners []string
	args := rest[2:]
	for len(args) > 0 {
		v, ok := strings.CutPrefix(args[0], "--owners")
		switch {
		case !ok:
			return usage
		case v == "" && len(args) > 1:
			v, args = args[1], args[2:]
		case strings.HasPrefix(v, "="):
			v, args = v[1:], args[1:]
		default:
			return usage
		}
		for _, o := range strings.Split(v, ",") {
			if o = strings.ToLower(strings.TrimSpace(o)); o != "" && !slices.Contains(owners, o) {
				owners = append(owners, o)
			}
		}
	}
	a, err := mail.ParseAddress(rest[1])
	if err != nil {
		return fmt.Errorf("%q is not an address such as \"Support <support@example.com>\": %w", rest[1], err)
	}
	addr := strings.ToLower(a.Address)
	switch {
	case inSettings(cfg, addr):
		return fmt.Errorf("%s is in ALIASZERO_ALIASES, change it there", addr)
	case !d.onOurDomain(addr):
		return fmt.Errorf("%s is not on %s. Add its domain first with: aliaszero domains add DOMAIN", addr, strings.Join(d.domains, " or "))
	case strings.HasPrefix(addr, cfg.ReplyPrefix):
		return fmt.Errorf("%s starts with the reply prefix %s", addr, cfg.ReplyPrefix)
	case len(owners) == 0 && cfg.ForwardTo == "":
		return fmt.Errorf("the settings file has no shared mailbox (ALIASZERO_OWNERS), so give %s its own with --owners you@mail.example", addr)
	}
	group := d.mailboxes(cfg, addr)
	for _, o := range owners {
		p, err := mail.ParseAddress(o)
		switch {
		case err != nil || p.Name != "" || strings.ToLower(p.Address) != o:
			return fmt.Errorf("--owners: %q must be one plain address such as you@mail.example", o)
		case d.onOurDomain(o):
			return fmt.Errorf("--owners: %s is on the relay's own domain, which would loop", o)
		}
		if g, ok := group[o]; ok && g != "the mailboxes "+strings.Join(owners, ",") {
			return fmt.Errorf("%s already answers for %s (a mailbox can answer for one group of addresses only)", o, g)
		}
	}
	changed, err := st.PutSupportAddress(ctx, store.SupportAddress{Addr: addr, Name: a.Name, Owners: owners})
	if err != nil {
		return err
	}
	if !changed {
		fmt.Fprintf(out, "%s is already set up like that\n", addr)
		return nil
	}
	to := "the shared mailboxes in ALIASZERO_OWNERS"
	if len(owners) > 0 {
		to = strings.Join(owners, ", ")
	}
	fmt.Fprintf(out, "%s now forwards to %s, from the next message, no restart needed\n", addr, to)
	return nil
}

// forwardsTo names where mail to a support address goes, and where it came
// from.
func forwardsTo(cfg config.Config, d liveDirectory, addr string) string {
	for _, in := range cfg.Inboxes {
		if strings.EqualFold(in.Alias, addr) {
			return strings.Join(in.Owners, ", ")
		}
	}
	for _, a := range d.addrs {
		if a.Addr == addr {
			if len(a.Owners) > 0 {
				return strings.Join(a.Owners, ", ") + " (database)"
			}
			return cfg.ForwardTo + " (database)"
		}
	}
	return cfg.ForwardTo
}
