package shield

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

// cfb reads the streams of a compound file, the container of old Office
// files and Outlook items (MS-CFB). Every chain is checked, so a broken or
// looping file is an error, never a hang.
type cfb struct {
	b       []byte
	shift   uint
	fat     []uint32
	minifat []uint32
	mini    []byte // the mini stream, which holds the small streams
	dir     []cfbEntry
}

type cfbEntry struct {
	name  string
	kind  byte // 1 storage, 2 stream, 5 root
	start uint32
	size  uint64
}

const (
	cfbEnd      = 0xfffffffe
	cfbMaxDir   = 20000 // directory entries
	cfbCutoff   = 4096  // smaller streams live in the mini stream (MS-CFB 2.2)
	cfbMaxBytes = 64 << 20
)

var errCFB = errors.New("broken compound file")

func readCFB(b []byte) (*cfb, error) {
	if len(b) < 512 || string(b[:8]) != "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" {
		return nil, errCFB
	}
	c := &cfb{b: b, shift: uint(binary.LittleEndian.Uint16(b[0x1e:]))}
	if c.shift != 9 && c.shift != 12 || binary.LittleEndian.Uint16(b[0x20:]) != 6 {
		return nil, errCFB
	}
	per := 1 << c.shift / 4
	// The sectors of the FAT are listed in the header, then in a chain of
	// DIFAT sectors (MS-CFB 2.5).
	var fatSectors []uint32
	for i := 0; i < 109; i++ {
		if s := binary.LittleEndian.Uint32(b[0x4c+4*i:]); s < cfbEnd-2 {
			fatSectors = append(fatSectors, s)
		}
	}
	next := binary.LittleEndian.Uint32(b[0x44:])
	for n := 0; next < cfbEnd-2; n++ {
		d, ok := c.sector(next)
		if !ok || n > len(b)>>c.shift {
			return nil, errCFB
		}
		for i := 0; i < per-1; i++ {
			if s := binary.LittleEndian.Uint32(d[4*i:]); s < cfbEnd-2 {
				fatSectors = append(fatSectors, s)
			}
		}
		next = binary.LittleEndian.Uint32(d[4*(per-1):])
	}
	if len(fatSectors) > len(b)>>c.shift {
		return nil, errCFB
	}
	for _, s := range fatSectors {
		d, ok := c.sector(s)
		if !ok {
			return nil, errCFB
		}
		for i := 0; i < per; i++ {
			c.fat = append(c.fat, binary.LittleEndian.Uint32(d[4*i:]))
		}
	}
	dir, err := c.chain(binary.LittleEndian.Uint32(b[0x30:]), false, cfbMaxDir*128)
	if err != nil {
		return nil, err
	}
	v3 := binary.LittleEndian.Uint16(b[0x1a:]) == 3
	for i := 0; i+128 <= len(dir); i += 128 {
		e := dir[i : i+128]
		l := int(binary.LittleEndian.Uint16(e[64:]))
		if l > 64 || l%2 != 0 {
			l = 0
		}
		u := make([]uint16, 0, 32)
		for k := 0; k+2 <= l; k += 2 {
			if v := binary.LittleEndian.Uint16(e[k:]); v != 0 {
				u = append(u, v)
			}
		}
		size := binary.LittleEndian.Uint64(e[120:])
		if v3 {
			size &= 0xffffffff // MS-CFB 2.6.3: readers ignore the high half in version 3
		}
		c.dir = append(c.dir, cfbEntry{name: string(utf16.Decode(u)), kind: e[66], start: binary.LittleEndian.Uint32(e[116:]), size: size})
	}
	if len(c.dir) == 0 || c.dir[0].kind != 5 {
		return nil, errCFB
	}
	if mf := binary.LittleEndian.Uint32(b[0x3c:]); mf < cfbEnd-2 {
		m, err := c.chain(mf, false, cfbMaxBytes)
		if err != nil {
			return nil, err
		}
		for i := 0; i+4 <= len(m); i += 4 {
			c.minifat = append(c.minifat, binary.LittleEndian.Uint32(m[i:]))
		}
	}
	if r := c.dir[0]; r.start < cfbEnd-2 && r.size > 0 {
		if c.mini, err = c.chain(r.start, false, int(min(r.size, cfbMaxBytes))); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *cfb) sector(n uint32) ([]byte, bool) {
	at := (int(n) + 1) << c.shift
	if n >= cfbEnd-2 || at < 0 || at+1<<c.shift > len(c.b) {
		return nil, false
	}
	return c.b[at : at+1<<c.shift], true
}

func (c *cfb) miniSector(n uint32) ([]byte, bool) {
	at := int(n) * 64
	if n >= cfbEnd-2 || at+64 > len(c.mini) {
		return nil, false
	}
	return c.mini[at : at+64], true
}

// chain reads the sectors from start on, at most limit bytes. A chain that
// loops or leaves the file is an error: it can't be longer than the file
// has sectors.
func (c *cfb) chain(start uint32, mini bool, limit int) ([]byte, error) {
	var out []byte
	fat, read, sectors := c.fat, c.sector, len(c.b)>>c.shift
	if mini {
		fat, read, sectors = c.minifat, c.miniSector, len(c.mini)/64
	}
	for n, s := 0, start; s != cfbEnd; n++ {
		d, ok := read(s)
		if !ok || int(s) >= len(fat) || n > sectors {
			return nil, errCFB
		}
		out = append(out, d...)
		if len(out) >= limit {
			return out[:limit], nil
		}
		s = fat[s]
	}
	return out, nil
}

// stream returns the content of the first stream with this name, compared
// without case as MS-CFB 2.6.4 does, or nil.
func (c *cfb) stream(name string) []byte {
	for _, e := range c.dir {
		if e.kind != 2 || !strings.EqualFold(e.name, name) || e.size > cfbMaxBytes {
			continue
		}
		var d []byte
		var err error
		if e.size < cfbCutoff {
			d, err = c.chain(e.start, true, int(e.size))
		} else {
			d, err = c.chain(e.start, false, int(e.size))
		}
		if err != nil || uint64(len(d)) < e.size {
			return nil
		}
		return d
	}
	return nil
}

// storage reports a storage whose name starts with prefix.
func (c *cfb) storage(prefix string) bool {
	for _, e := range c.dir {
		if e.kind == 1 && strings.HasPrefix(strings.ToLower(e.name), strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}

// xlm reports what an old Excel workbook stream holds that the checks of
// stream names can't see (MS-XLS 2.4): a sheet of Excel 4 macros or of a
// VBA module (BoundSheet8 with dt 1 or 6), or a password, behind which the
// sheets can't be read (FilePass).
func xlm(wb []byte) (macros, locked bool) {
	for i, n := 0, 0; i+4 <= len(wb) && n < 1<<16; n++ {
		typ, l := binary.LittleEndian.Uint16(wb[i:]), int(binary.LittleEndian.Uint16(wb[i+2:]))
		d := wb[i+4 : min(len(wb), i+4+l)]
		switch typ {
		case 0x0085: // BoundSheet8
			if len(d) >= 6 && (d[5] == 1 || d[5] == 6) {
				macros = true
			}
		case 0x002f: // FilePass
			locked = true
		case 0x000a: // EOF of the workbook globals
			return macros, locked
		}
		i += 4 + l
	}
	return macros, locked
}
