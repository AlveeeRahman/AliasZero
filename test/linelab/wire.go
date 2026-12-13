//go:build linux && amd64

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// wireConf is read from the control file. Loss and delay apply to each
// direction, so the round trip gets twice the delay.
type wireConf struct {
	LossPct      float64 `json:"loss_pct"`
	DelayMS      float64 `json:"delay_ms"`
	RateMbit     float64 `json:"rate_mbit"`      // 0 is unlimited
	QueuePackets int     `json:"queue_packets"`  // drop-tail limit at the rate limit
	BlockUDPPort int     `json:"block_udp_port"` // drop UDP to this port, like a firewall
}

// wire is a user-space stand-in for tc netem: it joins two network
// namespaces through one TUN device in each and passes every IP packet,
// TCP and UDP alike, with random loss, fixed delay and an optional rate.
func wire(nsA, nsB, ctl string) error {
	a, err := tunIn(nsA, "tA")
	if err != nil {
		return err
	}
	b, err := tunIn(nsB, "tB")
	if err != nil {
		return err
	}
	var mu sync.Mutex
	conf := wireConf{QueuePackets: 1000}
	load := func() {
		buf, err := os.ReadFile(ctl)
		if err != nil {
			return
		}
		c := wireConf{QueuePackets: 1000}
		if json.Unmarshal(buf, &c) == nil {
			mu.Lock()
			if c != conf {
				fmt.Fprintf(os.Stderr, "wire: %+v\n", c)
			}
			conf = c
			mu.Unlock()
		}
	}
	load()
	go func() {
		for range time.Tick(100 * time.Millisecond) {
			load()
		}
	}()
	get := func() wireConf { mu.Lock(); defer mu.Unlock(); return conf }
	go pass(a, b, get)
	pass(b, a, get)
	return nil
}

type pkt struct {
	at   time.Time
	data []byte
}

func pass(from, to *os.File, get func() wireConf) {
	out := make(chan pkt, 1<<16)
	go func() {
		for p := range out {
			if d := time.Until(p.at); d > 0 {
				time.Sleep(d)
			}
			to.Write(p.data)
		}
	}()
	var free time.Time // when the rate-limited link is free again
	buf := make([]byte, 65536)
	for {
		n, err := from.Read(buf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "wire read:", err)
			os.Exit(1)
		}
		c := get()
		p := buf[:n]
		if c.BlockUDPPort != 0 && len(p) >= 24 && p[0]>>4 == 4 && p[9] == 17 {
			ihl := int(p[0]&0xf) * 4
			if len(p) >= ihl+4 && int(binary.BigEndian.Uint16(p[ihl+2:])) == c.BlockUDPPort {
				continue
			}
		}
		if c.LossPct > 0 && rand.Float64()*100 < c.LossPct {
			continue
		}
		now := time.Now()
		dep := now
		if c.RateMbit > 0 {
			if free.After(now) {
				dep = free
			}
			tx := time.Duration(float64(n*8) / (c.RateMbit * 1e6) * float64(time.Second))
			maxQ := time.Duration(float64(c.QueuePackets*1500*8) / (c.RateMbit * 1e6) * float64(time.Second))
			if dep.Sub(now) > maxQ {
				continue
			}
			dep = dep.Add(tx)
			free = dep
		}
		out <- pkt{at: dep.Add(time.Duration(c.DelayMS * float64(time.Millisecond))), data: append([]byte(nil), p...)}
	}
}

// sysSetns is the setns system call number on linux/amd64.
const sysSetns = 308

// tunIn makes a TUN device in the network namespace at nsPath.
func tunIn(nsPath, name string) (*os.File, error) {
	type result struct {
		f   *os.File
		err error
	}
	ch := make(chan result)
	go func() {
		// This thread changes namespace and is thrown away afterwards.
		runtime.LockOSThread()
		ns, err := os.Open(nsPath)
		if err != nil {
			ch <- result{nil, err}
			return
		}
		defer ns.Close()
		if _, _, e := syscall.RawSyscall(sysSetns, ns.Fd(), syscall.CLONE_NEWNET, 0); e != 0 {
			ch <- result{nil, fmt.Errorf("setns %s: %v", nsPath, e)}
			return
		}
		fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
		if err != nil {
			ch <- result{nil, err}
			return
		}
		var req [40]byte
		copy(req[:16], name)
		binary.LittleEndian.PutUint16(req[16:], 0x0001|0x1000) // IFF_TUN | IFF_NO_PI
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0x400454ca, uintptr(unsafe.Pointer(&req[0]))); e != 0 {
			ch <- result{nil, fmt.Errorf("TUNSETIFF %s: %v", name, e)}
			return
		}
		ch <- result{os.NewFile(uintptr(fd), name), nil}
	}()
	r := <-ch
	return r.f, r.err
}
