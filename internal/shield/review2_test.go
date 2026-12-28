package shield

// Tests from the second review of the shield fixes (December 2026). Each was
// a way past the PDF check that pdf.js, the reader in Firefox, would run.

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

var catJS = "<</Type/Catalog/Pages 2 0 R/OpenAction<</S/JavaScript/JS(app.alert(1);" + strings.Repeat("var a=1; ", 60) + ")>>>>"

type pobj struct {
	num  int
	body string // full "N 0 obj ... endobj\n" text, or "" for a compressed object
	stm  int    // object stream holding it, when compressed
	idx  int
}

func zl(s string) string {
	var b bytes.Buffer
	w, _ := zlib.NewWriterLevel(&b, zlib.BestCompression)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

// build lays out a PDF: head, then objs in order (body text placed as given,
// offset found by searching for "N 0 obj" marker passed in off), then a hex
// encoded xref stream.
func build(head string, parts []string, offs map[int]string, comp map[int][2]int, size int) []byte {
	var b bytes.Buffer
	b.WriteString(head)
	for _, p := range parts {
		b.WriteString(p)
	}
	type ent struct {
		t    byte
		f, g int
	}
	ents := make([]ent, size+1)
	ents[0] = ent{0, 0, 65535}
	for n, mark := range offs {
		i := bytes.Index(b.Bytes(), []byte(mark))
		if i < 0 {
			panic("no mark " + mark)
		}
		ents[n] = ent{1, i, 0}
	}
	for n, c := range comp {
		ents[n] = ent{2, c[0], c[1]}
	}
	xn := size
	ents[xn] = ent{1, b.Len(), 0}
	var raw bytes.Buffer
	for _, e := range ents {
		raw.WriteByte(e.t)
		binary.Write(&raw, binary.BigEndian, uint32(e.f))
		binary.Write(&raw, binary.BigEndian, uint16(e.g))
	}
	hx := hex.EncodeToString(raw.Bytes()) + ">"
	start := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<</Type/XRef/Size %d/W[1 4 2]/Root 1 0 R/Filter/ASCIIHexDecode/Length %d>>\nstream\n%s\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", xn, size+1, len(hx), hx, start)
	return b.Bytes()
}

func pocObjstm(n int, filter string, enc func(string) string) string {
	data := "1 0 " + catJS
	e := enc(data)
	return fmt.Sprintf("%d 0 obj\n<</Type/ObjStm/N 1/First 4/Filter%s/Length %d>>\nstream\n%s\nendstream\nendobj\n", n, filter, len(e), e)
}

const pages = "2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n3 0 obj\n<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>\nendobj\n"

func hexEnc(s string) string { return hex.EncodeToString([]byte(s)) + ">" }

// runPoC fails unless the PDF was refused, or cleaned with no JavaScript
// name left that a reader could find.
func runPoC(t *testing.T, name string, in []byte) {
	t.Helper()
	out, st := pdf(in)
	switch {
	case st == pdfBroken:
	case st == pdfCleaned && !bytes.Contains(out, []byte("/JavaScript")) && !bytes.Contains(out, []byte("/JS(")):
	default:
		t.Errorf("%s: status %d (0 clean, 1 cleaned, 2 locked, 3 refused)", name, st)
	}
}

func TestReview2StrayParen(t *testing.T) {
	offs := map[int]string{2: "2 0 obj", 3: "3 0 obj", 5: "5 0 obj"}
	comp := map[int][2]int{1: {5, 0}}
	runPoC(t, "strayparen_hex", build("%PDF-1.7\n(\n", []string{pages, pocObjstm(5, "/ASCIIHexDecode", hexEnc)}, offs, comp, 6))
	runPoC(t, "straybracket_hex", build("%PDF-1.7\n[\n", []string{pages, pocObjstm(5, "/ASCIIHexDecode", hexEnc)}, offs, comp, 6))
	// Flate object stream behind a stray paren, after a small zlib bomb.
	bomb := zl(strings.Repeat(" ", 65<<20))
	bombObj := fmt.Sprintf("4 0 obj\n<</Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(bomb), bomb)
	offs4 := map[int]string{2: "2 0 obj", 3: "3 0 obj", 4: "4 0 obj", 5: "5 0 obj"}
	runPoC(t, "bomb_then_paren_flate", build("%PDF-1.7\n", []string{pages, bombObj, "(\n", pocObjstm(5, "/FlateDecode", zl)}, offs4, comp, 6))
	runPoC(t, "paren_flate_nobomb", build("%PDF-1.7\n(\n", []string{pages, pocObjstm(5, "/FlateDecode", zl)}, offs, comp, 6))
	// Same without the stray paren: proven bomb, then flate object stream.
	runPoC(t, "bomb_flate_noparen", build("%PDF-1.7\n", []string{pages, bombObj, pocObjstm(5, "/FlateDecode", zl)}, offs4, comp, 6))
}

func TestReview2NestedObjStm(t *testing.T) {
	inner := pocObjstm(5, "/FlateDecode", zl)
	outer := fmt.Sprintf("4 0 obj\n<</Filter/ASCIIHexDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(inner), inner)
	offs := map[int]string{2: "2 0 obj", 3: "3 0 obj", 4: "4 0 obj", 5: "5 0 obj"}
	comp := map[int][2]int{1: {5, 0}}
	runPoC(t, "nested_in_hex", build("%PDF-1.7\n", []string{pages, outer}, offs, comp, 6))
	outer2 := fmt.Sprintf("4 0 obj\n<</Type/XObject/Subtype/Image/Width 1/Height 1/BitsPerComponent 8/ColorSpace/DeviceGray/Filter/DCTDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(inner)+4, "\xff\xd8"+inner+"\xff\xd9")
	runPoC(t, "nested_in_image", build("%PDF-1.7\n", []string{pages, outer2}, offs, comp, 6))
}

func TestReview2FakeTrailer(t *testing.T) {
	offs := map[int]string{2: "2 0 obj", 3: "3 0 obj", 5: "5 0 obj"}
	comp := map[int][2]int{1: {5, 0}}
	runPoC(t, "faketrailer_hex", build("%PDF-1.7\ntrailer\n<</Encrypt 9 0 R>>\n", []string{pages, pocObjstm(5, "/ASCIIHexDecode", hexEnc)}, offs, comp, 6))
	runPoC(t, "fakexrefdict_hex", build("%PDF-1.7\n9 0 obj\n<</Type/XRef/Encrypt 8 0 R>>\nendobj\n", []string{pages, pocObjstm(5, "/ASCIIHexDecode", hexEnc)}, offs, comp, 6))
	// Object stream with an empty filter array: plain bytes to a reader.
	plain := "1 0 " + catJS
	ost := fmt.Sprintf("5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter[]/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(plain), plain)
	runPoC(t, "faketrailer_emptyfilter", build("%PDF-1.7\ntrailer\n<</Encrypt 9 0 R>>\n", []string{pages, ost}, offs, comp, 6))
}

func TestReview2HeaderEvasion(t *testing.T) {
	for name, hdr := range map[string]string{"nul": "1\x000\x00obj", "comment": "1 0 %x\nobj"} {
		inner := hdr + "\n" + catJS + "\nendobj\n"
		outer := fmt.Sprintf("4 0 obj\n<</Filter/ASCIIHexDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(inner), inner)
		offs := map[int]string{1: hdr, 2: "2 0 obj", 3: "3 0 obj", 4: "4 0 obj"}
		runPoC(t, "hdr_"+name, build("%PDF-1.7\n", []string{pages, outer}, offs, nil, 5))
	}
}

func TestReview2ManyStreams(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n(\n")
	z := zl("")
	for b.Len() < 24<<20 {
		b.WriteString("stream\n" + z + "\n")
	}
	st := time.Now()
	_, s := pdf(b.Bytes())
	if d := time.Since(st); d > 10*time.Second {
		t.Errorf("24 MB of tiny zlib streams took %v, status %d", d, s)
	}
}

func TestReview2HeaderDecimal(t *testing.T) {
	hdr := "1 0.0 obj"
	inner := hdr + "\n" + catJS + "\nendobj\n"
	outer := fmt.Sprintf("4 0 obj\n<</Filter/ASCIIHexDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(inner), inner)
	offs := map[int]string{1: hdr, 2: "2 0 obj", 3: "3 0 obj", 4: "4 0 obj"}
	runPoC(t, "hdr_decimal", build("%PDF-1.7\n", []string{pages, outer}, offs, nil, 5))
}
