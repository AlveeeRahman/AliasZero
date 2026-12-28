package server

import (
	"net"
	"net/netip"
	"sync"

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
	MaxConnsPerSource = 64
	// localReserve more are kept for this host itself (127.0.0.1 and ::1)
	// and the trusted proxies, so a health check still gets in when the
	// rest are taken.
	localReserve = 32
)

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
	return &connLimiter{Listener: ln, total: total, perSource: perSource, trusted: trusted, by: map[string]int{}}
}

type connLimiter struct {
	net.Listener
	total, perSource int
	trusted          []netip.Prefix

	mu   sync.Mutex
	open int
	by   map[string]int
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
		key := ratelimit.Key(a)
		l.mu.Lock()
		admit := l.open < l.total || (local && l.open < l.total+localReserve)
		if !local && l.by[key] >= l.perSource {
			admit = false
		}
		if admit {
			l.open++
			if !local {
				l.by[key]++
			}
		}
		l.mu.Unlock()
		if !admit {
			c.Close()
			continue
		}
		if local {
			key = ""
		}
		return &limitedConn{Conn: c, l: l, key: key}, nil
	}
}

func (l *connLimiter) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if key != "" {
		if l.by[key]--; l.by[key] <= 0 {
			delete(l.by, key)
		}
	}
}

// limitedConn gives its place back once, when it is closed.
type limitedConn struct {
	net.Conn
	l    *connLimiter
	key  string
	once sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c.key) })
	return err
}
