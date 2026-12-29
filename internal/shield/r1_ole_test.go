package shield

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

type cfbNode struct {
	name string
	data []byte    // a stream
	kids []cfbNode // a storage, when data is nil
}

// cfbOf writes a compound file (MS-CFB, version 3) with 512 byte sectors.
// Streams under 4096 bytes go to the mini stream, as real files do.
func cfbOf(tree []cfbNode) []byte {
	const end, free, fatSect = 0xfffffffe, 0xffffffff, 0xfffffffd
	type ent struct {
		name        string
		kind        byte
		data        []byte
		kids        []int
		start, size uint32
	}
	ents := []*ent{{name: "Root Entry", kind: 5}}
	var add func(parent int, ns []cfbNode)
	add = func(parent int, ns []cfbNode) {
		for _, n := range ns {
			i := len(ents)
			if n.data == nil {
				ents = append(ents, &ent{name: n.name, kind: 1})
				ents[parent].kids = append(ents[parent].kids, i)
				add(i, n.kids)
			} else {
				ents = append(ents, &ent{name: n.name, kind: 2, data: n.data})
				ents[parent].kids = append(ents[parent].kids, i)
			}
		}
	}
	add(0, tree)
	var sectors [][]byte
	var fat []uint32
	put := func(d []byte) uint32 {
		start := uint32(len(sectors))
		n := (len(d) + 511) / 512
		for k := 0; k < n; k++ {
			s := make([]byte, 512)
			copy(s, d[k*512:min(len(d), (k+1)*512)])
			sectors = append(sectors, s)
			if k < n-1 {
				fat = append(fat, start+uint32(k)+1)
			} else {
				fat = append(fat, end)
			}
		}
		if n == 0 {
			return end
		}
		return start
	}
	var mini []byte
	var minifat []uint32
	for _, e := range ents {
		if e.kind != 2 {
			continue
		}
		e.size = uint32(len(e.data))
		if len(e.data) >= 4096 {
			e.start = put(e.data)
			continue
		}
		e.start = uint32(len(mini) / 64)
		n := max(1, (len(e.data)+63)/64)
		for k := 0; k < n; k++ {
			if k < n-1 {
				minifat = append(minifat, e.start+uint32(k)+1)
			} else {
				minifat = append(minifat, end)
			}
		}
		mini = append(mini, e.data...)
		for len(mini)%64 != 0 || len(mini) < int(e.start+uint32(n))*64 {
			mini = append(mini, 0)
		}
	}
	ents[0].start, ents[0].size = put(mini), uint32(len(mini))
	mfBytes := make([]byte, 4*len(minifat))
	for i, v := range minifat {
		binary.LittleEndian.PutUint32(mfBytes[4*i:], v)
	}
	mfStart := put(mfBytes)
	var dir []byte
	right := map[int]uint32{}
	for _, e := range ents {
		for i, k := range e.kids {
			right[k] = free
			if i+1 < len(e.kids) {
				right[k] = uint32(e.kids[i+1])
			}
		}
	}
	for i, e := range ents {
		r := make([]byte, 128)
		u := utf16.Encode([]rune(e.name))
		for k, v := range u {
			binary.LittleEndian.PutUint16(r[2*k:], v)
		}
		binary.LittleEndian.PutUint16(r[64:], uint16(2*len(u)+2))
		r[66], r[67] = e.kind, 1
		binary.LittleEndian.PutUint32(r[68:], free)
		rr, ok := right[i]
		if !ok {
			rr = free
		}
		binary.LittleEndian.PutUint32(r[72:], rr)
		child := uint32(free)
		if len(e.kids) > 0 {
			child = uint32(e.kids[0])
		}
		binary.LittleEndian.PutUint32(r[76:], child)
		binary.LittleEndian.PutUint32(r[116:], e.start)
		binary.LittleEndian.PutUint32(r[120:], e.size)
		dir = append(dir, r...)
	}
	dirStart := put(dir)
	nf := 1
	for len(fat)+nf > nf*128 {
		nf++
	}
	fatStart := uint32(len(sectors))
	for k := 0; k < nf; k++ {
		fat = append(fat, fatSect)
	}
	for len(fat) < nf*128 {
		fat = append(fat, free)
	}
	for k := 0; k < nf; k++ {
		s := make([]byte, 512)
		for i := 0; i < 128; i++ {
			binary.LittleEndian.PutUint32(s[4*i:], fat[k*128+i])
		}
		sectors = append(sectors, s)
	}
	h := make([]byte, 512)
	copy(h, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
	binary.LittleEndian.PutUint16(h[0x18:], 0x3e)
	binary.LittleEndian.PutUint16(h[0x1a:], 3)
	binary.LittleEndian.PutUint16(h[0x1c:], 0xfffe)
	binary.LittleEndian.PutUint16(h[0x1e:], 9)
	binary.LittleEndian.PutUint16(h[0x20:], 6)
	binary.LittleEndian.PutUint32(h[0x2c:], uint32(nf))
	binary.LittleEndian.PutUint32(h[0x30:], dirStart)
	binary.LittleEndian.PutUint32(h[0x38:], 4096)
	binary.LittleEndian.PutUint32(h[0x3c:], mfStart)
	binary.LittleEndian.PutUint32(h[0x40:], uint32((len(mfBytes)+511)/512))
	binary.LittleEndian.PutUint32(h[0x44:], end)
	for i := 0; i < 109; i++ {
		v := uint32(free)
		if i < nf {
			v = fatStart + uint32(i)
		}
		binary.LittleEndian.PutUint32(h[0x4c+4*i:], v)
	}
	return append(h, bytes.Join(sectors, nil)...)
}

func biff(recs ...[]byte) []byte { return bytes.Join(recs, nil) }

func rec(typ uint16, d []byte) []byte {
	r := make([]byte, 4, 4+len(d))
	binary.LittleEndian.PutUint16(r, typ)
	binary.LittleEndian.PutUint16(r[2:], uint16(len(d)))
	return append(r, d...)
}

func sheet(name string, dt byte) []byte {
	return rec(0x0085, append([]byte{0, 0, 0, 0, 0, dt, byte(len(name)), 0}, name...))
}

var bof = rec(0x0809, []byte{0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})

// F7: an old workbook with an Excel 4 macro sheet, or with a password that
// hides its sheets, and an Outlook item that holds files are taken out.
func TestR1OldOfficeHidden(t *testing.T) {
	u := func(s string) []byte {
		var b []byte
		for _, v := range utf16.Encode([]rune(s)) {
			b = binary.LittleEndian.AppendUint16(b, v)
		}
		return b
	}
	for name, d := range map[string][]byte{
		"budget.xls": cfbOf([]cfbNode{{name: "Workbook", data: biff(bof, sheet("Sheet1", 0), sheet("Macro1", 1), rec(0x000a, nil))}}),
		"big.xls":    cfbOf([]cfbNode{{name: "Workbook", data: append(biff(bof, sheet("Macro1", 1), rec(0x000a, nil)), make([]byte, 5000)...)}}),
		"locked.xls": cfbOf([]cfbNode{{name: "Workbook", data: biff(bof, rec(0x002f, []byte{1, 0, 1, 0}), sheet("Sheet1", 0), rec(0x000a, nil))}}),
		"fwd.msg": cfbOf([]cfbNode{{name: "__properties_version1.0", data: make([]byte, 32)}, {name: "__substg1.0_0037001F", data: u("Invoice")},
			{name: "__attach_version1.0_#00000000", kids: []cfbNode{{name: "__substg1.0_3707001F", data: u("invoice.exe")}, {name: "__substg1.0_37010102", data: []byte(fakeExe)}}}}),
	} {
		if _, _, r := one(t, name, "application/octet-stream", d); len(r.Withheld()) != 1 {
			t.Errorf("%s: %+v", name, r.Notes)
		}
	}
}

// An ordinary old workbook and an Outlook item without files still pass,
// with the usual note.
func TestR1OrdinaryOldOfficeStillPasses(t *testing.T) {
	xls := cfbOf([]cfbNode{{name: "Workbook", data: biff(bof, sheet("Sheet1", 0), sheet("Chart1", 2), rec(0x000a, nil), rec(0x0809, make([]byte, 16)))}, {name: "\x05SummaryInformation", data: make([]byte, 200)}})
	h, got, r := one(t, "numbers.xls", "application/vnd.ms-excel", xls)
	if !bytes.Equal(got, xls) || len(r.Withheld()) != 0 || !strings.Contains(h.Get("Content-Disposition"), "numbers.xls") {
		t.Errorf("%+v", r.Notes)
	}
	msg := cfbOf([]cfbNode{{name: "__properties_version1.0", data: make([]byte, 32)}, {name: "__substg1.0_0037001F", data: []byte("H\x00i\x00")}})
	if _, got, r := one(t, "note.msg", "application/vnd.ms-outlook", msg); !bytes.Equal(got, msg) || len(r.Withheld()) != 0 {
		t.Errorf("%+v", r.Notes)
	}
	// The reader reads what the writer wrote, small streams included.
	c, err := readCFB(xls)
	if err != nil || len(c.stream("workbook")) == 0 || len(c.stream("\x05SummaryInformation")) != 200 {
		t.Fatalf("%v", err)
	}
}

// A broken or looping compound file makes no trouble.
func FuzzCFB(f *testing.F) {
	f.Add(cfbOf([]cfbNode{{name: "Workbook", data: biff(bof, sheet("Macro1", 1))}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := readCFB(b); err == nil {
			_, _ = xlm(c.stream("Workbook"))
		}
	})
}
