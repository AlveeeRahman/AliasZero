package shield

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

// zipFlagged builds a zip whose members are stored as they are, and marks the
// ones named in locked as encrypted (general purpose flag bit 0) in both the
// local header and the central directory, as an attacker can.
func zipFlagged(locked map[string]bool, files ...string) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		h := &zip.FileHeader{Name: files[i], Method: zip.Store}
		f, _ := w.CreateHeader(h)
		_, _ = f.Write([]byte(files[i+1]))
	}
	_ = w.Close()
	d := b.Bytes()
	for name := range locked {
		for _, sig := range []string{"PK\x03\x04", "PK\x01\x02"} {
			at := 0
			for {
				k := bytes.Index(d[at:], []byte(sig))
				if k < 0 {
					break
				}
				k += at
				nameAt, flagAt := k+30, k+6
				if sig == "PK\x01\x02" {
					nameAt, flagAt = k+46, k+8
				}
				if bytes.HasPrefix(d[nameAt:], []byte(name)) {
					d[flagAt] |= 1
				}
				at = k + 4
			}
		}
	}
	return d
}

func members(t *testing.T, z []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		out[f.Name] = string(b)
	}
	return out
}

var fakeExe = string(append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"), make([]byte, 200)...))

// F1: one member flagged as encrypted must not let the plain members through
// unread.
func TestR1ZipWithOneLockedMember(t *testing.T) {
	d := zipFlagged(map[string]bool{"readme.txt": true},
		"readme.txt", "\x8a\x11secret", "invoice.exe", fakeExe, "open-me.js", "WScript.Shell.Run('calc')",
		"statement.html", "<html><body><script>alert(1)</script><p>Your statement</p></body></html>", "notes.txt", "plain words")
	h, got, r := one(t, "documents.zip", "application/zip", d)
	if !strings.Contains(h.Get("Content-Disposition"), "documents.zip") {
		t.Fatalf("the archive was taken out whole: %+v", r.Notes)
	}
	m := members(t, got)
	for n, v := range m {
		if strings.Contains(v, "MZ\x90") || strings.Contains(v, "WScript") || strings.Contains(v, "<script") || strings.Contains(v, "secret") {
			t.Errorf("%s came through unread: %q", n, v)
		}
	}
	if m["notes.txt"] != "plain words" || !strings.Contains(m["statement.html"], "Your statement") {
		t.Errorf("ordinary members lost: %v", m)
	}
	withheld := strings.Join(r.Withheld(), " ")
	for _, n := range []string{"readme.txt", "invoice.exe", "open-me.js"} {
		if !strings.Contains(withheld, n) {
			t.Errorf("%s not named as taken out: %+v", n, r.Notes)
		}
	}
}

// F1: a zip whose every member has a password can't be looked into, so it is
// taken out with a note. The caller keeps the original.
func TestR1ZipAllLocked(t *testing.T) {
	d := zipFlagged(map[string]bool{"a.txt": true, "b.txt": true}, "a.txt", "\x01\x02", "b.txt", "\x03\x04")
	if _, _, r := one(t, "locked.zip", "application/zip", d); len(r.Withheld()) == 0 || !strings.Contains(r.Notes[len(r.Notes)-1].Why, "password") {
		t.Errorf("%+v", r.Notes)
	}
}

// F1: a zip whose central directory and local headers disagree is read
// differently by different programs, so it is taken out.
func TestR1ZipHeadersDisagree(t *testing.T) {
	plain := zipFlagged(nil, "a.txt", "hello", "b.txt", "world")
	// Encrypted in the local header only.
	d := bytes.Clone(plain)
	d[bytes.Index(d, []byte("PK\x03\x04"))+6] |= 1
	// Another name in the local header than in the central directory.
	e := bytes.Clone(plain)
	e[bytes.Index(e, []byte("PK\x03\x04"))+30] = 'x'
	// A member that only the local headers know about, hidden in front.
	hidden := zipFlagged(nil, "run.exe", fakeExe)
	f := append(bytes.Clone(hidden[:bytes.Index(hidden, []byte("PK\x01\x02"))]), plain...)
	for name, z := range map[string][]byte{"local-flag.zip": d, "local-name.zip": e, "hidden.zip": f} {
		if _, err := zip.NewReader(bytes.NewReader(z), int64(len(z))); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, r := one(t, name, "application/zip", z); len(r.Withheld()) != 1 || r.Withheld()[0] != name {
			t.Errorf("%s: %+v", name, r.Notes)
		}
	}
}

// An ordinary zip, with a data descriptor as zip.Writer writes it, still
// passes with no note at all.
func TestR1OrdinaryZipStillPasses(t *testing.T) {
	d := zipOf("report.txt", "Quarterly numbers", "data/table.csv", "a,b\n1,2\n")
	_, got, r := one(t, "report.zip", "application/zip", d)
	if len(r.Notes) != 0 {
		t.Fatalf("%+v", r.Notes)
	}
	if m := members(t, got); m["report.txt"] != "Quarterly numbers" || m["data/table.csv"] != "a,b\n1,2\n" {
		t.Errorf("%v", m)
	}
}
