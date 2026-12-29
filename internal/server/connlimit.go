package server

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/AlveeeRahman/AliasZero/internal/ratelimit"
)

// Connection caps for the HTTP listener. Each open connection holds a file
// handle until net/http's header or idle timeout ends it, so a client that
// opens thousands and never finishes a request could use up the process's
// handles: accept fails, and so do the database and outbound mail. The caps
// keep that from happening. The numbers are far above what the Worker, a
// proxy and key directory clients use.
const (
	// MaxConns is the most connections open at once from all sources.
	MaxConns = 2048
	// MaxConnsPerSource is the most from one source: one IPv4 address or
	// one IPv6 /64, as for the request limits.
	MaxConnsPerSource = 16
	// localReserve more are kept for this host itself (127.0.0.1 and ::1)
	// and the trusted proxies, so a health check still gets in when the
	// rest are taken.
	localReserve = 32
)

// perNetwork is the most connections from one network: an IPv4 /24 or an
// IPv6 /48, the blocks one party usually holds. An attacker with many
// addresses in one network gets no more than this.
func perNetwork(perSource int) int { return 4 * perSource }

// network is the key of the network a, see perNetwork.
func network(a netip.Addr) string {
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// Listen listens on addr for the HTTP server with the connection caps. A
// connection past a cap is closed as soon as it is accepted, so it costs a
// handle for no longer than that. trusted are the trusted proxies, whose
// connections carry many clients and so count only toward MaxConns.
func Listen(addr string, trusted []netip.Prefix) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return limitListener(ln, MaxConns, MaxConnsPerSource, trusted), nil
}

func limitListener(ln net.Listener, total, perSource int, trusted []netip.Prefix) net.Listener {
	return &connLimiter{Listener: ln, total: total, perSource: perSource, trusted: trusted, by: map[string]int{}, nets: map[string][]*limitedConn{}}
}

type connLimiter struct {
	net.Listener
	total, perSource int
	trusted          []netip.Prefix

	mu   sync.Mutex
	open int
	by   map[string]int            // outside connections by source
	nets map[string][]*limitedConn // outside connections by network, oldest first
}

// local reports a source that may use the reserve and has no cap of its
// own: this host's own loopback address, or a trusted proxy.
func (l *connLimiter) local(a netip.Addr) bool {
	if a == netip.IPv6Loopback() || a == netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return true
	}
	for _, p := range l.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (l *connLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		a, ok := remoteAddr(c.RemoteAddr().String())
		if !ok {
			c.Close()
			continue
		}
		local := l.local(a)
		lc := &limitedConn{Conn: c, l: l}
		if !local {
			lc.key, lc.net = ratelimit.Key(a), network(a)
		}
		victim, admit := l.admit(lc, local)
		if victim != nil {
			victim.Conn.Close()
		}
		if !admit {
			c.Close()
			continue
		}
		return lc, nil
	}
}

// admit counts lc in when it fits. An outside connection that finds every
// place taken takes the oldest place of the network that holds the most,
// when that network holds more than its own does: every network then gets
// its share, however many others hold connections open, and a flood can
// only push out its own. A network's own places are shared the same way
// among its sources: a source that finds its network full takes the oldest
// place of the source there that holds the most, when that one holds at
// least two more than this source. So clients that share a /24 or /48
// with a busy one, as behind a carrier's NAT or in one cloud's range,
// still get in, and the busy one can't take the place back. In a network
// that must give a place up, it is taken from the busiest source, never
// from one that holds a few. Mail servers count by client address too
// (Postfix's smtpd_client_connection_count_limit, Exim's
// smtp_accept_max_per_host); the network places only keep one party with
// many addresses from taking every place. victim is the connection to
// close for it.
func (l *connLimiter) admit(lc *limitedConn, local bool) (victim *limitedConn, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if local {
		if l.open >= l.total+localReserve {
			return nil, false
		}
		l.open++
		return nil, true
	}
	have := l.by[lc.key]
	if have >= l.perSource {
		return nil, false
	}
	mine := l.nets[lc.net]
	switch {
	case len(mine) >= perNetwork(l.perSource):
		if victim = l.fairShare(mine, have); victim == nil {
			return nil, false
		}
	case l.open >= l.total:
		big := ""
		for k, cs := range l.nets {
			if big == "" || len(cs) > len(l.nets[big]) {
				big = k
			}
		}
		if big != "" && big != lc.net && len(l.nets[big]) > len(mine)+1 {
			cs := l.nets[big]
			k, _ := busiest(cs)
			victim = l.takeOldest(cs, k)
		} else {
			victim = l.fairShare(mine, have)
		}
		if victim == nil || l.open >= l.total {
			return victim, false
		}
	}
	l.open++
	l.by[lc.key]++
	l.nets[lc.net] = append(l.nets[lc.net], lc)
	return victim, true
}

// fairShare pushes out the oldest connection of the source in network cs
// that holds the most, when it holds at least two more than have, the
// count of the source asking. It returns nil when no source holds that
// many: the places are then shared about evenly already.
func (l *connLimiter) fairShare(cs []*limitedConn, have int) *limitedConn {
	k, n := busiest(cs)
	if n <= have+1 {
		return nil
	}
	return l.takeOldest(cs, k)
}

// busiest is the source in network cs that holds the most connections and
// how many it holds. Of two that hold as many, it is the one whose oldest
// connection is older.
func busiest(cs []*limitedConn) (key string, n int) {
	count := make(map[string]int, len(cs))
	for _, c := range cs {
		count[c.key]++
	}
	for _, c := range cs {
		if count[c.key] > n {
			key, n = c.key, count[c.key]
		}
	}
	return key, n
}

// takeOldest takes the oldest connection of source key in network cs out
// of the counts, under mu, and returns it to be closed. A connection that
// is closing on its own is passed over.
func (l *connLimiter) takeOldest(cs []*limitedConn, key string) *limitedConn {
	for _, v := range cs {
		if v.key == key && v.released.CompareAndSwap(false, true) {
			l.forget(v)
			return v
		}
	}
	return nil
}

// forget takes c out of the counts, under mu.
func (l *connLimiter) forget(c *limitedConn) {
	l.open--
	if c.key == "" {
		return
	}
	if l.by[c.key]--; l.by[c.key] <= 0 {
		delete(l.by, c.key)
	}
	cs := l.nets[c.net]
	for i, x := range cs {
		if x == c {
			cs = append(cs[:i:i], cs[i+1:]...)
			break
		}
	}
	if len(cs) == 0 {
		delete(l.nets, c.net)
	} else {
		l.nets[c.net] = cs
	}
}

func (l *connLimiter) release(c *limitedConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.forget(c)
}

// limitedConn gives its place back once, when it is closed or pushed out.
type limitedConn struct {
	net.Conn
	l        *connLimiter
	key, net string // "" for this host and trusted proxies
	released atomic.Bool
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	if c.released.CompareAndSwap(false, true) {
		c.l.release(c)
	}
	return err
}
