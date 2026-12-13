package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/line"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

const benchFrom, benchRcpt = "relay@example.net", "desk@example.org"

var hybrid = []tls.CurveID{tls.X25519MLKEM768}

type benchHandler struct{ slowFrom string }

func (h benchHandler) Handle(_ context.Context, from, _ string, _ []byte) (relay.Result, error) {
	if h.slowFrom != "" && from == h.slowFrom {
		time.Sleep(3 * time.Second)
	}
	return relay.Forwarded, nil
}

// benchServer receives on Line (QUIC) and on one TLS 1.3 over TCP listener
// that reads the same frames one after another, the way one SMTP or
// HTTP/1.1 connection does.
func benchServer(args []string) error {
	fs := flag.NewFlagSet("bench-server", flag.ExitOnError)
	lineAddr := fs.String("line", "10.0.0.2:7443", "")
	tcpAddr := fs.String("tcp", "10.0.0.2:7444", "")
	keys := fs.String("keys", "", "")
	slow := fs.String("slow-from", "slow@example.net", "")
	fs.Parse(args)
	srvID, err := line.LoadKeyFile(filepath.Join(*keys, "server.key"))
	if err != nil {
		return err
	}
	cliID, err := line.LoadKeyFile(filepath.Join(*keys, "client.key"))
	if err != nil {
		return err
	}
	h := benchHandler{slowFrom: *slow}
	srv := &line.Server{Identity: srvID, Domain: "example.org", Peers: map[string][]string{cliID.Pin: {"example.net"}},
		Handler: h, RequirePQ: true, Stats: &line.Stats{}, Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	go func() {
		if err := srv.ListenAndServe(context.Background(), *lineAddr); err != nil {
			fmt.Fprintln(os.Stderr, "line:", err)
			os.Exit(1)
		}
	}()
	ln, err := tls.Listen("tcp", *tcpAddr, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{srvID.Cert}, CurvePreferences: hybrid})
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			r := bufio.NewReaderSize(c, 256<<10)
			for {
				from, n, err := readFrame(r)
				if err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
					return
				}
				h.Handle(context.Background(), from, "", nil)
				if _, err := io.WriteString(c, "250 ok\n"); err != nil {
					return
				}
			}
		}()
	}
}

func frame(from string, raw []byte) []byte {
	b := []byte("AZL1")
	b = binary.BigEndian.AppendUint16(b, uint16(len(from)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(benchRcpt)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(raw)))
	b = append(b, from...)
	b = append(b, benchRcpt...)
	return append(b, raw...)
}

func readFrame(r io.Reader) (string, int, error) {
	var h [12]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return "", 0, err
	}
	if string(h[:4]) != "AZL1" {
		return "", 0, errors.New("bad magic")
	}
	fl, rl, n := binary.BigEndian.Uint16(h[4:]), binary.BigEndian.Uint16(h[6:]), binary.BigEndian.Uint32(h[8:])
	addr := make([]byte, int(fl)+int(rl))
	if _, err := io.ReadFull(r, addr); err != nil {
		return "", 0, err
	}
	return string(addr[:fl]), int(n), nil
}

// job is one message to send and, when done, how long it took.
type job struct {
	from string
	raw  []byte
	tag  string
}

type sendFn func(j job) (time.Duration, error)

func lineSend(addr, keys string) (sendFn, func(), error) {
	srvID, err := line.LoadKeyFile(filepath.Join(keys, "server.key"))
	if err != nil {
		return nil, nil, err
	}
	cliID, err := line.LoadKeyFile(filepath.Join(keys, "client.key"))
	if err != nil {
		return nil, nil, err
	}
	c := &line.Client{Identity: cliID, RequirePQ: true}
	t := line.Target{Domain: "example.org", Pin: srvID.Pin, Addr: addr}
	return func(j job) (time.Duration, error) {
		start := time.Now()
		_, err := c.Deliver(context.Background(), t, line.Envelope{From: j.from, Rcpt: benchRcpt, Raw: j.raw})
		return time.Since(start), err
	}, c.Close, nil
}

// tcpSend pipelines frames on one TLS connection and matches replies in
// order.
func tcpSend(addr, cc string) (sendFn, func(), error) {
	d := &net.Dialer{}
	if cc != "" {
		// TCP_CONGESTION picks the congestion control for this connection only.
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, cc)
			}); err != nil {
				return err
			}
			return serr
		}
	}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, CurvePreferences: hybrid})
	if err != nil {
		return nil, nil, err
	}
	if conn.ConnectionState().CurveID != tls.X25519MLKEM768 {
		return nil, nil, errors.New("tcp baseline did not get the hybrid key exchange")
	}
	type waiter struct {
		start time.Time
		done  chan time.Duration
	}
	var mu sync.Mutex // orders writes and the reply queue together
	queue := make(chan waiter, 1<<16)
	go func() {
		r := bufio.NewReader(conn)
		for w := range queue {
			if _, err := r.ReadString('\n'); err != nil {
				fmt.Fprintln(os.Stderr, "tcp reply:", err)
				os.Exit(1)
			}
			w.done <- time.Since(w.start)
		}
	}()
	return func(j job) (time.Duration, error) {
		w := waiter{time.Now(), make(chan time.Duration, 1)}
		mu.Lock()
		queue <- w
		_, err := conn.Write(frame(j.from, j.raw))
		mu.Unlock()
		if err != nil {
			return 0, err
		}
		return <-w.done, nil
	}, func() { conn.Close() }, nil
}

func benchClient(args []string) error {
	fs := flag.NewFlagSet("bench-client", flag.ExitOnError)
	proto := fs.String("proto", "line", "line or tcp")
	lineAddr := fs.String("line", "10.0.0.2:7443", "")
	tcpAddr := fs.String("tcp", "10.0.0.2:7444", "")
	keys := fs.String("keys", "", "")
	n := fs.Int("n", 1000, "messages, or rounds for v2 and v3")
	size := fs.Int("size", 16<<10, "bytes per message")
	window := fs.Int("window", 8, "messages in flight")
	pattern := fs.String("pattern", "loss", "loss (8 in flight), steady, v2 or v3")
	label := fs.String("label", "", "loss_pct,delay_ms,rate_mbit for the CSV")
	out := fs.String("out", "", "CSV to append to")
	cc := fs.String("tcp-cc", "cubic", "TCP congestion control for the baseline")
	interval := fs.Duration("interval", 50*time.Millisecond, "time between messages for the steady pattern")
	fs.Parse(args)

	var send sendFn
	var closeFn func()
	var err error
	if *proto == "line" {
		send, closeFn, err = lineSend(*lineAddr, *keys)
	} else {
		send, closeFn, err = tcpSend(*tcpAddr, *cc)
		*proto = "tcp-" + *cc
	}
	if err != nil {
		return err
	}
	defer closeFn()
	body := func(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
	// One message first so the handshake is not timed.
	if _, err := send(job{from: benchFrom, raw: body(1024)}); err != nil {
		return fmt.Errorf("warm up: %w", err)
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	var fmu sync.Mutex
	record := func(i int, tag string, d time.Duration, sz int) {
		fmu.Lock()
		fmt.Fprintf(f, "%s,%s,%s,%d,%s,%d,%.3f\n", *proto, *pattern, *label, i, tag, sz, float64(d.Microseconds())/1000)
		fmu.Unlock()
	}
	small := body(*size)
	switch *pattern {
	case "loss":
		sem := make(chan struct{}, *window)
		var wg sync.WaitGroup
		for i := range *n {
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				d, err := send(job{from: benchFrom, raw: small})
				if err != nil {
					fmt.Fprintln(os.Stderr, "send:", err)
					return
				}
				record(i, "msg", d, *size)
			}()
		}
		wg.Wait()
	case "steady":
		// Messages arrive at a steady rate whatever happens to earlier ones,
		// as mail does, so a loss shows up as delay for the messages behind it.
		var wg sync.WaitGroup
		t0 := time.Now()
		for i := range *n {
			time.Sleep(time.Until(t0.Add(time.Duration(i) * *interval)))
			wg.Add(1)
			go func() {
				defer wg.Done()
				d, err := send(job{from: benchFrom, raw: small})
				if err != nil {
					fmt.Fprintln(os.Stderr, "send:", err)
					return
				}
				record(i, "msg", d, *size)
			}()
		}
		wg.Wait()
	case "v2":
		// Four 1 MiB messages, then one small one, as in the paper's vector 2.
		large := body(1 << 20)
		for i := range *n {
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() { defer wg.Done(); send(job{from: benchFrom, raw: large}) }()
			}
			time.Sleep(5 * time.Millisecond) // the large ones go first
			d, err := send(job{from: benchFrom, raw: small})
			if err != nil {
				return err
			}
			record(i, "small_after_4_large", d, *size)
			wg.Wait()
		}
	case "v3":
		// One message whose handling takes 3 s, then small ones behind it.
		for i := range *n {
			done := make(chan struct{})
			go func() { send(job{from: "slow@example.net", raw: small}); close(done) }()
			time.Sleep(5 * time.Millisecond)
			d, err := send(job{from: benchFrom, raw: small})
			if err != nil {
				return err
			}
			record(i, "small_behind_slow", d, *size)
			<-done
		}
	default:
		return fmt.Errorf("unknown pattern %q", *pattern)
	}
	return nil
}

func keysCmd(dir string) error {
	os.MkdirAll(dir, 0o700)
	for _, n := range []string{"server.key", "client.key"} {
		p := filepath.Join(dir, n)
		if _, err := os.Stat(p); err == nil {
			continue
		}
		if _, err := line.GenerateKeyFile(p); err != nil {
			return err
		}
	}
	return nil
}

var _ = strings.TrimSpace
var _ net.Conn
