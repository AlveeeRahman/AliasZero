package relay

import (
	"strconv"
	"strings"
)

// hopHeader carries how many hops a message had made when the relay
// forwarded it. A forward is a new message whose Received lines start
// again, so without it a loop through another forwarder is never seen.
const hopHeader = "X-AliasZero-Hops"

// maxHops is the most hops a message may make before the relay calls it a
// loop. 50 is the Received limit Stalwart uses (inbound/data.rs,
// max_received_headers) and Postfix's hopcount_limit default.
const maxHops = 50

// hops is the number of Received lines in msg plus the hop count an
// earlier forward by this relay wrote. A value that does not parse counts
// as zero; a sender who writes a large one only stops their own mail.
func hops(msg *Message) int {
	n := len(msg.Header.Values("Received"))
	if v, err := strconv.Atoi(strings.TrimSpace(msg.Header.Get(hopHeader))); err == nil && v > 0 {
		if v > 1000 {
			v = 1000
		}
		n += v
	}
	return n
}
