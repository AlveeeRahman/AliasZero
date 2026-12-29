package relay

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/textproto"
	"sort"
	"strings"
	"testing"
	"time"
)

func zlibBytes(b []byte) []byte {
	var z bytes.Buffer
	w, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
	w.Write(b)
	w.Close()
	return z.Bytes()
}

// testPDF lays out objects as a PDF file. A stream object is written with
// streamObj.
func testPDF(objs ...[]byte) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	var offs []int
	for i, o := range objs {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x)
	return b.Bytes()
}

func streamObj(d []byte) []byte {
	z := zlibBytes(d)
	return append(append([]byte(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n", len(z))), z...), []byte("\nendstream")...)
}

// cidPDF draws text with a Type0 font (Identity-H): the page holds only
// glyph ids, and the ToUnicode CMap maps them back to the characters, as
// copy and paste and pdftotext read them (ISO 32000-1, 9.10.3). With
// ranges, the CMap uses bfrange in place of bfchar.
func cidPDF(text string, ranges bool) []byte {
	set := map[rune]bool{}
	for _, c := range text {
		set[c] = true
	}
	var chars []rune
	for c := range set {
		chars = append(chars, c)
	}
	sort.Slice(chars, func(i, j int) bool { return chars[i] < chars[j] })
	gid := map[rune]int{}
	for i, c := range chars {
		gid[c] = i + 1
	}
	var shown strings.Builder
	for _, c := range text {
		fmt.Fprintf(&shown, "%04X", gid[c])
	}
	var cmap strings.Builder
	cmap.WriteString("/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /T1 def\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n")
	if ranges {
		fmt.Fprintf(&cmap, "%d beginbfrange\n", len(chars))
		for _, c := range chars {
			fmt.Fprintf(&cmap, "<%04X> <%04X> <%04X>\n", gid[c], gid[c], c)
		}
		cmap.WriteString("endbfrange\n")
	} else {
		fmt.Fprintf(&cmap, "%d beginbfchar\n", len(chars))
		for _, c := range chars {
			fmt.Fprintf(&cmap, "<%04X> <%04X>\n", gid[c], c)
		}
		cmap.WriteString("endbfchar\n")
	}
	cmap.WriteString("endcmap CMapName currentdict /CMap defineresource pop end end")
	// The text is shown in two pieces with a kerning step between them, as
	// TJ arrays do.
	h := shown.String()
	half := len(h) / 8 * 4
	return testPDF(
		[]byte("<< /Type /Catalog /Pages 2 0 R >>"),
		[]byte("<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
		[]byte("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"),
		streamObj([]byte("BT /F1 14 Tf 72 700 Td [<"+h[:half]+"> -120 <"+h[half:]+">] TJ ET")),
		[]byte("<< /Type /Font /Subtype /Type0 /BaseFont /Arial /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>"),
		[]byte("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Arial /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>"),
		streamObj([]byte(cmap.String())),
	)
}

// r3-mail E: a PDF print of an earlier mail drawn with a CID font holds the
// address only as glyph ids and a ToUnicode CMap, and went out unchanged.
func TestR4APDFWithACIDFontNamingTheOwnerIsRefused(t *testing.T) {
	for _, ranges := range []bool{false, true} {
		pdf := cidPDF("From: Owner <owner@gmail.example>", ranges)
		if bytes.Contains(pdf, []byte("owner@gmail.example")) {
			t.Fatal("the test PDF holds the address as text")
		}
		refused(t, `multipart/mixed; boundary="b"`, attachmentReply(pdf, "application/pdf", "earlier-mail.pdf"), errFileNamesOwner)
	}
	// The same file with other text goes out.
	pdf := cidPDF("Invoice 1042, total 30 EUR", false)
	if _, err := leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {`multipart/mixed; boundary="b"`}},
		[]byte(strings.ReplaceAll(attachmentReply(pdf, "application/pdf", "invoice.pdf"), "\n", "\r\n"))); err != nil {
		t.Fatalf("a CID font PDF without the address: %v", err)
	}
}

// pngWith is a 1x1 PNG with the given chunks before its image data.
func pngWith(chunks ...[]byte) []byte {
	chunk := func(kind string, data []byte) []byte {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint32(len(data)))
		b.WriteString(kind)
		b.Write(data)
		binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(kind), data...)))
		return b.Bytes()
	}
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	b.Write(chunk("IHDR", []byte{0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0}))
	for _, c := range chunks {
		kind, data, _ := bytes.Cut(c, []byte(":"))
		b.Write(chunk(string(kind), data))
	}
	b.Write(chunk("IDAT", zlibBytes([]byte{0, 0})))
	b.Write(chunk("IEND", nil))
	return b.Bytes()
}

// r3-mail E: a PNG whose compressed text chunk (zTXt, or iTXt with its
// compression flag) holds the address went out unchanged.
func TestR4APNGWithTheAddressInACompressedTextChunkIsRefused(t *testing.T) {
	// Long enough that deflate codes it rather than storing it as is.
	addr := []byte("Written by Owner <owner@gmail.example> on a Monday morning, as the label for the parcel, owner")
	for name, c := range map[string][]byte{
		"zTXt":            append([]byte("zTXt:Author\x00\x00"), zlibBytes(addr)...),
		"iTXt compressed": append([]byte("iTXt:Author\x00\x01\x00en\x00Author\x00"), zlibBytes(addr)...),
		"iTXt plain":      append([]byte("iTXt:Author\x00\x00\x00en\x00\x00"), addr...),
		"tEXt":            append([]byte("tEXt:Author\x00"), addr...),
	} {
		png := pngWith(c)
		if name != "tEXt" && name != "iTXt plain" && bytes.Contains(png, []byte("owner@gmail.example")) {
			t.Fatalf("%s: the test PNG holds the address as text", name)
		}
		t.Run(name, func(t *testing.T) {
			refused(t, `multipart/mixed; boundary="b"`, attachmentReply(png, "image/png", "label.png"), errFileNamesOwner)
		})
	}
	// A PNG with other text in its chunks goes out.
	png := pngWith(append([]byte("zTXt:Software\x00\x00"), zlibBytes([]byte("GIMP 2.10"))...))
	if _, err := leakScrubber().Scrub(textproto.MIMEHeader{"Content-Type": {`multipart/mixed; boundary="b"`}},
		[]byte(strings.ReplaceAll(attachmentReply(png, "image/png", "label.png"), "\n", "\r\n"))); err != nil {
		t.Fatalf("a PNG without the address: %v", err)
	}
}

func wrapped76(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out []string
	for len(s) > 76 {
		out = append(out, s[:76])
		s = s[76:]
	}
	return strings.Join(append(out, s), "\n")
}

// r3-mail E: a reply holding a base64 block that decodes to the owner's
// address went out unchanged. A base64 run of plausible length in a text
// part is decoded and checked like an attached file.
func TestR4ABase64BlockInATextPartNamingTheOwnerIsRefused(t *testing.T) {
	block := wrapped76([]byte("From: Owner <owner@gmail.example>\r\nlog line 1\r\nlog line 2 with some more text to wrap the block\r\n"))
	for name, c := range map[string]struct{ ct, body string }{
		"plain":           {"text/plain; charset=utf-8", "Here is the log you asked for, base64:\n\n" + block + "\n"},
		"after a word":    {"text/plain; charset=utf-8", "Here it is\n" + block + "\nThanks\n"},
		"in a data URL":   {"text/html; charset=utf-8", `<p>see</p><a href="data:text/plain;base64,` + strings.ReplaceAll(block, "\n", "") + `">log</a>`},
		"a PNG as base64": {"text/plain; charset=utf-8", "image:\n" + wrapped76(pngWith(append([]byte("zTXt:Author\x00\x00"), zlibBytes([]byte("Written by Owner <owner@gmail.example> on a Monday morning, as the label for the parcel"))...))) + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			refused(t, c.ct, c.body, errFileNamesOwner)
		})
	}
	// Base64 that names nobody, and words that only look like base64, go out.
	out := scrubFor(t, "text/plain; charset=utf-8", "Token:\n"+wrapped76([]byte(strings.Repeat("hello world, nothing here. ", 6)))+"\nInternationalization and Accessibility matter.\n")
	if !bytes.Contains(out, []byte("Internationalization")) {
		t.Fatalf("plain text changed:\n%s", out)
	}
}

// A bfrange over the whole 4-byte code space that maps nothing costs no
// more than the entry bound.
func TestR4AHugeCMapRangeIsBounded(t *testing.T) {
	start := time.Now()
	m := parseCMap([]byte("1 begincodespacerange <00000000> <FFFFFFFF> endcodespacerange\n2 beginbfrange\n<00000000> <FFFFFFFF> []\n<00000000> <FFFFFFFF> <>\nendbfrange\n1 beginbfchar <0001> <0041> endbfchar"))
	if m == nil || time.Since(start) > time.Second {
		t.Fatalf("parse took %v, %v", time.Since(start), m)
	}
}
