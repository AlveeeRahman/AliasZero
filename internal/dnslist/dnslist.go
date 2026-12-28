// Package dnslist reads a setting that names one to three DNSSEC-validating
// resolvers, such as ALIASZERO_PIPE_RESOLVER=127.0.0.1:53,127.0.0.1:5353, so
// a check that trusts the AD bit still works when one resolver is down.
//
// Every resolver in the list must validate. The AD bit is trusted only from
// a resolver on this machine (RFC 4035 section 4.9.3, RFC 7672 section
// 2.1.1), and the config package refuses any other address unless the owner
// sets NAME_REMOTE=on. A resolver is asked only when the one before it gave
// no answer or SERVFAIL. An answer without the AD bit is never asked again
// of another resolver to get a different result.
package dnslist

import (
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Max is how many resolvers a setting may name, the same limit glibc's
// resolv.conf has for nameserver lines.
const Max = 3

// Split returns the resolvers named in a comma list, in order, without
// blanks.
func Split(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// TryNext reports whether a resolver's answer, or its failure to give one,
// sends the question to the next resolver in the list: no answer at all
// (err is set), or SERVFAIL, which a validating resolver also gives for an
// answer it could not validate. The next resolver validates on its own, so a
// zone that is really broken fails there too.
func TryNext(rcode dnsmessage.RCode, err error) bool {
	return err != nil || rcode == dnsmessage.RCodeServerFailure
}
