package shield

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// A PDF with a password can't be looked into, so it can't be cleaned. Locked
// bank statements and payslips are ordinary mail, and Gmail holds back only
// archives with a password, not PDFs, so it arrives as it came with a note
// that says it was not checked, never held.
func TestR5PDFWithAPasswordArrivesWithANote(t *testing.T) {
	for _, n := range []string{"js-r3-owner", "js-r6-password"} {
		_, got, r := one(t, "enc.pdf", "application/pdf", pdfFile(t, n))
		if len(r.Withheld()) != 0 || !bytes.Equal(got, pdfFile(t, n)) {
			t.Errorf("%s: withheld %v, same bytes %v", n, r.Withheld(), bytes.Equal(got, pdfFile(t, n)))
		}
		var noted bool
		for _, x := range r.Notes {
			noted = noted || x.Action == Unchecked && strings.Contains(x.Why, "password")
		}
		if !noted {
			t.Errorf("%s: no note that it has a password: %+v", n, r.Notes)
		}
	}
	// A PDF with an empty password still opens and is checked as before.
	for _, n := range []string{"plain-r4", "plain-r6"} {
		_, got, r := one(t, "ok.pdf", "application/pdf", pdfFile(t, n))
		if len(r.Withheld()) != 0 || !bytes.Equal(got, pdfFile(t, n)) {
			t.Errorf("%s: %+v", n, r.Notes)
		}
	}
}

func zipBytes(t *testing.T, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		f, _ := w.Create(files[i])
		_, _ = f.Write([]byte(files[i+1]))
	}
	if len(files) > 2 && files[len(files)-1] == "" {
		_ = w.SetComment("startxref\n0\n%%EOF")
	}
	_ = w.Close()
	return b.Bytes()
}

// FS6: a zip after the end of a PDF still opens as a zip. The bytes after
// the last %%EOF, which no PDF reader shows, are left out of the copy, and
// a PDF that is a zip anyway is two kinds of file at once.
func TestR5PDFWithAZipAfterItsEnd(t *testing.T) {
	plain := pdfFile(t, "plain")
	exe := "MZ\x90\x00" + strings.Repeat("\x00", 60)
	zipped := append(bytes.Clone(plain), zipBytes(t, "invoice.exe", exe, "run.js", "x")...)
	_, got, r := one(t, "pdfzip.pdf", "application/pdf", zipped)
	if len(r.Withheld()) == 0 && (!bytes.Equal(got, plain) || !r.Lossy()) {
		t.Errorf("%d bytes left, %+v", len(got)-len(plain), r.Notes)
	}
	if _, err := zip.NewReader(bytes.NewReader(got), int64(len(got))); err == nil {
		t.Error("the copy still opens as a zip")
	}
	// The zip's own comment ends in %%EOF, so the PDF seems to end after it.
	tricky := append(bytes.Clone(plain), zipBytes(t, "invoice.exe", exe, "c", "")...)
	_, got, r = one(t, "pdfzip2.pdf", "application/pdf", tricky)
	if w := r.Withheld(); len(w) != 1 || len(got) > 0 && bytes.Contains(got, []byte("invoice.exe")) {
		t.Errorf("%+v", r.Notes)
	}
	// A line end or padding after %%EOF is ordinary and changes nothing.
	for _, tail := range []string{"", "\n", "\r\n", "\x00\x00\x00\n"} {
		in := append(bytes.Clone(plain), tail...)
		_, got, r := one(t, "ok.pdf", "application/pdf", in)
		if r.Lossy() || !bytes.HasPrefix(got, plain) {
			t.Errorf("%q: %+v", tail, r.Notes)
		}
	}
}
