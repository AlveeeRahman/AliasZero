package shield

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The files in testdata/pdf were made with qpdf. The js ones start a script
// when they are opened, and hide it in an encrypted object stream.
func pdfFile(t testing.TB, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", "pdf", name+".pdf"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A PDF encrypted with an empty password opens in every reader without a
// question, so it is checked and cleaned like any other PDF.
func TestEmptyPasswordIsNoLock(t *testing.T) {
	_, want := pdf(pdfFile(t, "js"))
	if want != pdfCleaned {
		t.Fatalf("the same file without encryption: %d", want)
	}
	for _, n := range []string{"js-r2", "js-r3", "js-r4-rc4", "js-r4-aes", "js-r5", "js-r6", "js-r6-owner"} {
		in := pdfFile(t, n)
		out, st := pdf(in)
		if st != pdfCleaned || len(out) != len(in) {
			t.Errorf("%s: status %d, %d bytes of %d", n, st, len(out), len(in))
			continue
		}
		if _, again := pdf(out); again != pdfClean {
			t.Errorf("%s: a second look finds more: %d", n, again)
		}
		if !packed(t, in, "/JavaScript") || packed(t, out, "/JavaScript") || !packed(t, out, "/Title") {
			t.Errorf("%s: the script is still there, or something else is gone", n)
		}
		readable(t, n, out)
	}
	for _, n := range []string{"plain", "plain-r4", "plain-r6"} {
		in := pdfFile(t, n)
		if out, st := pdf(in); st != pdfClean || !bytes.Equal(in, out) {
			t.Errorf("%s: an ordinary PDF came out changed, or with status %d", n, st)
		}
	}
	// With a real password nobody can look inside, and the note stays.
	for _, n := range []string{"js-r3-owner", "js-r6-password"} {
		if _, st := pdf(pdfFile(t, n)); st != pdfLocked {
			t.Errorf("%s: status %d", n, st)
		}
	}
}

// An object stream that doesn't decrypt is one a reader may still find
// something in, so the file is not passed on.
func TestBrokenEncryptedObjectStream(t *testing.T) {
	for _, n := range []string{"js-r4-aes", "js-r6"} {
		b := pdfFile(t, n)
		for _, s := range scanPDF(b).streams {
			if s.objstm() {
				b[s.start+20] ^= 0x55
			}
		}
		if _, st := pdf(b); st != pdfBroken {
			t.Errorf("%s: status %d", n, st)
		}
	}
}

// packed reports whether the object streams of a PDF hold a name.
func packed(t *testing.T, b []byte, name string) bool {
	k := openPDF(b)
	if k == nil {
		t.Fatal("no key")
	}
	for _, s := range scanPDF(b).streams {
		if !s.objstm() {
			continue
		}
		z, _, ok := k.open(s.num, s.gen, b[s.start:s.end])
		budget := 1 << 20
		p, err, _ := inflate(z, &budget)
		if !ok || err != nil {
			t.Fatal("the object stream does not open", err)
		}
		if bytes.Contains(p, []byte(name)) {
			return true
		}
	}
	return false
}

// readable checks with qpdf, when this machine has it, that the cleaned file
// is still a whole PDF.
func readable(t *testing.T, name string, b []byte) {
	if _, err := exec.LookPath("qpdf"); err != nil {
		return
	}
	f := filepath.Join(t.TempDir(), "x.pdf")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("qpdf", "--check", f).CombinedOutput(); err != nil {
		t.Errorf("%s: %v\n%s", name, err, out)
	}
}

func FuzzEncryptedPDF(f *testing.F) {
	for _, n := range []string{"js-r2", "js-r4-aes", "js-r6", "plain-r4"} {
		f.Add(pdfFile(f, n))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		if out, _ := pdf(b); len(out) != len(b) {
			t.Fatal("the length changed")
		}
	})
}
