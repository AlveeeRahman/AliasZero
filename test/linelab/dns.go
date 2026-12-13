package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type rr struct {
	typ  uint16
	data []byte
}

// dnsServe answers A and SRV queries from a zone file of lines
// "name A 10.0.0.1" and "name SRV priority weight port target".
// Names it doesn't know get NXDOMAIN, known names with no record of the
// asked type get an empty answer.
func dnsServe(addr, zonePath string) error {
	zone := map[string][]rr{}
	f, err := os.Open(zonePath)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(fs[0], "."))
		switch fs[1] {
		case "A":
			ip := netip.MustParseAddr(fs[2]).As4()
			zone[name] = append(zone[name], rr{1, ip[:]})
		case "SRV":
			var d []byte
			for _, v := range fs[2:5] {
				n, _ := strconv.Atoi(v)
				d = binary.BigEndian.AppendUint16(d, uint16(n))
			}
			d = append(d, encName(fs[5])...)
			zone[name] = append(zone[name], rr{33, d})
		case "NONE":
			zone[name] = append(zone[name], rr{})
		}
	}
	f.Close()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		q := buf[:n]
		if n < 12 {
			continue
		}
		name, off, ok := readName(q, 12)
		if !ok || off+4 > n {
			continue
		}
		qtype := binary.BigEndian.Uint16(q[off:])
		recs, known := zone[strings.ToLower(name)]
		resp := append([]byte(nil), q[:off+4]...)
		flags := uint16(0x8400) // response, authoritative
		if q[2]&1 != 0 {
			flags |= 0x0100 // copy recursion desired
		}
		flags |= 0x0080 // recursion available
		if !known {
			flags |= 3 // NXDOMAIN
		}
		var ans []byte
		count := 0
		for _, r := range recs {
			if r.typ != qtype || r.typ == 0 {
				continue
			}
			ans = append(ans, 0xc0, 12)
			ans = binary.BigEndian.AppendUint16(ans, r.typ)
			ans = binary.BigEndian.AppendUint16(ans, 1)
			ans = binary.BigEndian.AppendUint32(ans, 60)
			ans = binary.BigEndian.AppendUint16(ans, uint16(len(r.data)))
			ans = append(ans, r.data...)
			count++
		}
		binary.BigEndian.PutUint16(resp[2:], flags)
		binary.BigEndian.PutUint16(resp[4:], 1)
		binary.BigEndian.PutUint16(resp[6:], uint16(count))
		binary.BigEndian.PutUint16(resp[8:], 0)
		binary.BigEndian.PutUint16(resp[10:], 0)
		resp = append(resp, ans...)
		pc.WriteTo(resp, from)
	}
}

func encName(s string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func readName(m []byte, off int) (string, int, bool) {
	var parts []string
	for off < len(m) {
		l := int(m[off])
		off++
		if l == 0 {
			return strings.Join(parts, "."), off, true
		}
		if l&0xc0 != 0 || off+l > len(m) {
			return "", 0, false
		}
		parts = append(parts, string(m[off:off+l]))
		off += l
	}
	return "", 0, false
}

var _ = fmt.Sprint
