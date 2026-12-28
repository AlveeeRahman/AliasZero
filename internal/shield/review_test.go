package shield

// Regression tests for the mail shield review of December 2026. Each one was
// a way past the shield; the test name says which finding it closes.

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"io"
	"strings"
	"testing"
)

func zlibBest(s string) []byte {
	var z bytes.Buffer
	w, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return z.Bytes()
}

func unzlib(b []byte) string {
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return ""
	}
	p, _ := io.ReadAll(r)
	return string(p)
}

const jsObj = "1 0 <</S/JavaScript/JS(app.alert(1))>>"

// noScript fails unless the PDF was refused, or no reader-visible JavaScript
// is left in it, plain or in its first stream.
func noScript(t *testing.T, in string) {
	t.Helper()
	got, st := pdf([]byte(in))
	if st == pdfBroken {
		return
	}
	if len(got) != len(in) {
		t.Fatalf("the size changed")
	}
	if bytes.Contains(got, []byte("/JavaScript")) || bytes.Contains(got, []byte("/JS(")) {
		t.Fatalf("plain JavaScript left, status %d", st)
	}
	if i := bytes.Index(got, []byte("stream\n")); i >= 0 && strings.Contains(unzlib(got[i+7:]), "/JavaScript") {
		t.Fatalf("JavaScript left in the object stream, status %d", st)
	}
	if st != pdfCleaned {
		t.Fatalf("status %d, want cleaned", st)
	}
}

// C1: the word stream inside a string no longer hides the objects after it.
func TestReviewC1StreamWordInString(t *testing.T) {
	noScript(t, "%PDF-1.7\n1 0 obj\n<</Type/Catalog/Title(>>stream\n)/OpenAction<</S/JavaScript/JS(app.alert(1))>>/Subject(endstream)>>\nendobj\n")
	noScript(t, "%PDF-1.7\n%>>stream\n1 0 obj\n<</OpenAction<</S/JavaScript/JS(a)>>>>\nendobj\n% endstream\n")
	noScript(t, "%PDF-1.7\n1 0 obj\n<</T<3e3e>/OpenAction<</S/JavaScript/JS(a)>>>>\nendobj\n")
}

// H1: an object stream is found by its tokens, whatever the dictionary holds.
func TestReviewH1ObjStmFound(t *testing.T) {
	z := zlibBest(jsObj)
	noScript(t, fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/Producer(myobj)/N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(z), z))
	noScript(t, fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode%s/Length %d>>\nstream\n%s\nendstream\nendobj\n", strings.Repeat(" ", 2100), len(z), z))
	// Readers load an object stream by /N and /First, with or without /Type.
	noScript(t, fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(z), z))
	// A length kept in an object of its own.
	noScript(t, fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length 6 0 R>>\nstream\n%s\nendstream\nendobj\n6 0 obj\n%d\nendobj\n", z, len(z)))
}

// H2: the stream ends where /Length says, and a cut object stream is refused.
func TestReviewH2FakeEndstream(t *testing.T) {
	first := []byte("2 0 (endstream) ")
	rest := " " + jsObj
	var raw bytes.Buffer
	raw.Write([]byte{0x78, 0x01})
	raw.WriteByte(0x00) // a stored block, not the last one
	_ = binary.Write(&raw, binary.LittleEndian, uint16(len(first)))
	_ = binary.Write(&raw, binary.LittleEndian, ^uint16(len(first)))
	raw.Write(first)
	fw, _ := flate.NewWriter(&raw, flate.BestCompression)
	_, _ = fw.Write([]byte(rest))
	_ = fw.Close()
	_ = binary.Write(&raw, binary.BigEndian, adler32.Checksum(append(append([]byte{}, first...), rest...)))
	z := raw.Bytes()
	noScript(t, fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 2/First 8/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(z), z))

	cut := zlibBest(jsObj + strings.Repeat(" padding", 50))
	cut = cut[:len(cut)/2]
	in := fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(cut), cut)
	if _, st := pdf([]byte(in)); st != pdfBroken {
		t.Errorf("a cut object stream gave status %d", st)
	}
}

// H3: only an /Encrypt key in a trailer or a cross-reference stream locks a
// PDF, and an object stream that unpacks is checked even then.
func TestReviewH3FakeEncrypt(t *testing.T) {
	z := zlibBest(jsObj)
	noScript(t, fmt.Sprintf("%%PDF-1.7\n%%/Encrypt\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(z), z))
	noScript(t, fmt.Sprintf("%%PDF-1.7\n1 0 obj\n<</Title(/Encrypt)>>\nendobj\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(z), z))
	in := fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\ntrailer\n<</Root 1 0 R/Encrypt 9 0 R>>\n", len(z), z)
	got, st := pdf([]byte(in))
	if st != pdfLocked || strings.Contains(unzlib(got[bytes.Index(got, []byte("stream\n"))+7:]), "/JavaScript") {
		t.Errorf("an object stream that unpacks was left in a locked PDF: %d", st)
	}
	// Truly encrypted data does not unpack, and is passed on with a note.
	enc := fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length 16>>\nstream\n%s\nendstream\nendobj\ntrailer\n<</Root 1 0 R/Encrypt 9 0 R>>\n", "\x9a\x13\xf0\x01\xee\x42\x77\x10\x08\x99\xab\xcd\xef\x01\x23\x45")
	if _, st := pdf([]byte(enc)); st != pdfLocked {
		t.Errorf("an encrypted PDF gave status %d", st)
	}
}

// Plain objects written inside encoded stream data are refused, because a
// reader parses an object wherever its table points.
func TestReviewObjectInsideEncodedData(t *testing.T) {
	data := "\xff\xd8\xff 7 0 obj <</S/JavaScript/JS(a)>> endobj \xff\xd9"
	in := fmt.Sprintf("%%PDF-1.7\n4 0 obj\n<</Subtype/Image/Filter/DCTDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", len(data), data)
	if _, st := pdf([]byte(in)); st != pdfBroken {
		t.Errorf("status %d", st)
	}
}

// A filter or length behind a reference that can't be read here, or an
// object stream with a filter not read here, is not taken on trust.
func TestReviewObjStmOddFilter(t *testing.T) {
	z := zlibBest(jsObj)
	for _, f := range []string{"/Filter 9 0 R", "/Filter/LZWDecode", "/Filter[/ASCIIHexDecode/FlateDecode]", "/Filter/FlateDecode/DecodeParms<</Predictor 12>>"} {
		in := fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 1/First 4%s/Length %d>>\nstream\n%s\nendstream\nendobj\n", f, len(z), z)
		if _, st := pdf([]byte(in)); st != pdfBroken {
			t.Errorf("%s: status %d", f, st)
		}
	}
	// A length that can't be proven: the stream is unpacked from its start.
	in := fmt.Sprintf("%%PDF-1.7\n5 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length 8 0 R>>\nstream\n%s\nendstream\nendobj\n", z)
	if _, st := pdf([]byte(in)); st != pdfBroken {
		t.Errorf("unproven length: status %d", st)
	}
}

// Ordinary PDFs are not changed, and pictures inside them are left alone.
func TestReviewHarmlessPDFUnchanged(t *testing.T) {
	page := zlibBest("BT /F1 12 Tf 72 712 Td (Hello, the invoice is attached) Tj ET")
	img := zlibBest(strings.Repeat("\x01\x02\x03/JS\x00", 1000)) // pixel bytes that happen to spell a name
	in := fmt.Sprintf("%%PDF-1.7\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n3 0 obj\n<</Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n4 0 obj\n<</Type/XObject/Subtype/Image/Width 10/Height 10/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\ntrailer\n<</Root 1 0 R>>\n%%%%EOF\n",
		len(page), page, len(img), img)
	got, st := pdf([]byte(in))
	if st != pdfClean || string(got) != in {
		t.Errorf("a harmless PDF was changed: status %d", st)
	}
}

// One PDF can't make the cleaner unpack without end.
func TestReviewPDFInflateBudget(t *testing.T) {
	z := zlibBest(strings.Repeat(" ", 30<<20))
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "%d 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream\nendobj\n", i+5, len(z), z)
	}
	if _, st := pdf(b.Bytes()); st != pdfBroken {
		t.Errorf("status %d", st)
	}
}
