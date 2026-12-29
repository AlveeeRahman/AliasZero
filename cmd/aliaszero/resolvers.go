package main

import (
	"context"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/AlveeeRahman/AliasZero/internal/dnslist"
	"github.com/AlveeeRahman/AliasZero/internal/mxsec"
)

// resolverProbe asks one resolver for the root zone's SOA record with the
// DNSSEC OK bit. The root zone is signed, so a validating resolver answers
// with the AD bit set. Tests replace it.
var resolverProbe = func(ctx context.Context, server string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	a, err := mxsec.UDPQuery(ctx, server, ".", dnsmessage.TypeSOA)
	return a.AD, err
}

// resolverDoctor checks every resolver a DNSSEC setting names. A resolver
// that does not validate is reported, because a list that mixes validating
// and non-validating resolvers gives answers that change from one query to
// the next. what says what the resolvers check, for the messages.
func resolverDoctor(setting, list, what string, named bool, say func(level, msg string, a ...any)) {
	servers := dnslist.Split(list)
	if len(servers) == 0 {
		return
	}
	for _, srv := range servers {
		if h, _, _ := net.SplitHostPort(srv); h != "localhost" && !net.ParseIP(h).IsLoopback() {
			say("WARN", "%s: %s is not on this machine (%s_REMOTE=on): its DNSSEC answers are trusted only as far as the path to it is secured", setting, srv, setting)
		}
		ad, err := resolverProbe(context.Background(), srv)
		switch {
		case err != nil:
			say("WARN", "%s: %s did not answer a DNSSEC check (%v). While it is down the next resolver in the list is asked, and with none left %s waits", setting, srv, err, what)
		case !ad && named:
			say("FAIL", "%s: %s answers without checking DNSSEC (no AD bit for the signed root zone). A DANE check through it never counts, and when a resolver before it is down, mail goes without one. Use a validating resolver such as Unbound, or take it out of %s", setting, srv, setting)
		case !ad:
			// Picked from /etc/resolv.conf, not named by the owner.
			say("WARN", "%s is not set, and %s from /etc/resolv.conf answers without checking DNSSEC, so %s goes without DANE. Set %s to a validating resolver such as Unbound to use DANE", setting, srv, what, setting)
		default:
			say("ok", "%s: %s checks DNSSEC", setting, srv)
		}
	}
	if len(servers) == 1 && named {
		say("note", "%s names one resolver, so when it is down %s waits. A second validating resolver on this machine, such as a second Unbound on 127.0.0.1@5353, listed as %s,127.0.0.1:5353, keeps it going", setting, what, strings.TrimSpace(servers[0]))
	} else if named {
		say("ok", "%s: %d resolvers, asked in this order when one is down", setting, len(servers))
	}
}
