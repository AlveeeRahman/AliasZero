package shield

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"strings"
	"testing"
)

// jsPDF is a one-page PDF whose open action is act, with prefix in front of
// the %PDF- mark.
func jsPDF(prefix, act string) []byte {
	objs := []string{"<</Type/Catalog/Pages 2 0 R/OpenAction 4 0 R>>", "<</Type/Pages/Count 1/Kids[3 0 R]>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>", act}
	var b bytes.Buffer
	b.WriteString(prefix + "%PDF-1.7\n")
	offs := []int{}
	for i, o := range objs {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	at := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, at)
	return b.Bytes()
}

const jsAct = `<</S/JavaScript/JS(app.alert\('x'\))>>`

// F2: bytes of another format in front of %PDF- must not let a PDF pass as an
// archive: PDF readers look for the mark in the first kilobyte.
func TestR1PDFBehindArchiveMagic(t *testing.T) {
	for name, prefix := range map[string]string{"bzip2": "BZh91AY&SY\n", "gzip": "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", "rar": "Rar!\x1a\x07\x00", "ole": "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"} {
		in := jsPDF(prefix, jsAct)
		h, got, r := one(t, "invoice.pdf", "application/pdf", in)
		if h.Get("Content-Disposition") != "" && (bytes.Contains(got, []byte("/JavaScript")) || bytes.Contains(got, []byte("/JS"))) {
			t.Errorf("%s: passed with its script: %+v", name, r.Notes)
		}
		// Inside a zip too.
		_, got, r = one(t, "statements.zip", "application/zip", zipOf("statement.pdf", string(in), "a.txt", "hi"))
		for n, v := range members(t, got) {
			if strings.Contains(v, "/JavaScript") {
				t.Errorf("%s in zip: %s passed: %+v", name, n, r.Notes)
			}
		}
	}
}

// F2: a file whose content is one kind and whose name says another never
// keeps the name that would open it in the wrong program.
func TestR1NameFollowsContent(t *testing.T) {
	rar := "Rar!\x1a\x07\x00" + strings.Repeat("\x00\x01", 40)
	h, _, r := one(t, "invoice.pdf", "application/pdf", []byte(rar))
	if cd := h.Get("Content-Disposition") + h.Get("Content-Type"); strings.Contains(cd, ".pdf") || strings.Contains(cd, "application/pdf") {
		t.Errorf("kept a PDF name: %v %+v", h, r.Notes)
	}
	bin := strings.Repeat("\x00\x07\x13\x99", 64)
	if h, _, _ := one(t, "contract.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", []byte(bin)); strings.Contains(h.Get("Content-Disposition"), ".docx") || strings.Contains(h.Get("Content-Type"), "openxml") {
		t.Errorf("kept a Word name: %v", h)
	}
	// What the name and the content agree on keeps its name.
	if h, _, _ := one(t, "notes.rar", "application/octet-stream", []byte(rar)); !strings.Contains(h.Get("Content-Disposition"), "notes.rar") {
		t.Errorf("%v", h)
	}
}

func tarOf(t *testing.T, gz bool, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.Writer = &b
	var g *gzip.Writer
	if gz {
		g = gzip.NewWriter(&b)
		w = g
	}
	tw := tar.NewWriter(w)
	for i := 0; i < len(files); i += 2 {
		h := &tar.Header{Name: files[i], Mode: 0o644, Size: int64(len(files[i+1])), Typeflag: tar.TypeReg}
		if strings.HasPrefix(files[i+1], "->") {
			h = &tar.Header{Name: files[i], Linkname: files[i+1][2:], Typeflag: tar.TypeSymlink}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			_, _ = tw.Write([]byte(files[i+1]))
		}
	}
	_ = tw.Close()
	if g != nil {
		_ = g.Close()
	}
	return b.Bytes()
}

func tarFiles(t *testing.T, b []byte, gz bool) map[string]string {
	t.Helper()
	var r io.Reader = bytes.NewReader(b)
	if gz {
		g, err := gzip.NewReader(r)
		if err != nil {
			t.Fatal(err)
		}
		r = g
	}
	tr := tar.NewReader(r)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(tr)
		out[h.Name] = string(d)
	}
}

// F16: tar and tar.gz are read like zip: programs inside are taken out.
func TestR1TarArchives(t *testing.T) {
	for _, gz := range []bool{false, true} {
		name := "files.tar"
		if gz {
			name = "backup.tar.gz"
		}
		in := tarOf(t, gz, "invoice.exe", fakeExe, "docs/readme.txt", "hello", "page.html", "<script>alert(1)</script><p>ok</p>")
		h, got, r := one(t, name, "application/octet-stream", in)
		if !strings.Contains(h.Get("Content-Disposition"), name) {
			t.Fatalf("%s: %v %+v", name, h, r.Notes)
		}
		m := tarFiles(t, got, gz)
		if _, ok := m["invoice.exe"]; ok || m["docs/readme.txt"] != "hello" || strings.Contains(m["page.html"], "script") {
			t.Errorf("%s: %v", name, m)
		}
		if w := r.Withheld(); len(w) != 1 || w[0] != "invoice.exe" {
			t.Errorf("%s: %+v", name, r.Notes)
		}
	}
	// A name that climbs out of the folder is read differently by different
	// programs.
	for _, in := range [][]byte{tarOf(t, false, "../../x.txt", "x"), tarOf(t, false, "/etc/cron.d/x", "x")} {
		if _, _, r := one(t, "x.tar", "application/x-tar", in); len(r.Withheld()) != 1 || r.Withheld()[0] != "x.tar" {
			t.Errorf("%+v", r.Notes)
		}
	}
	// A link can point anywhere on the computer that unpacks it, so it is
	// left out and the files stay.
	_, got, r := one(t, "x.tar", "application/x-tar", tarOf(t, false, "etc", "->/etc", "readme.txt", "hi"))
	if m := tarFiles(t, got, false); len(m) != 1 || m["readme.txt"] != "hi" || len(r.Notes) != 1 || r.Notes[0].Action != Cleaned {
		t.Errorf("%v %+v", m, r.Notes)
	}
	// A gzip file of one document.
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	_, _ = g.Write([]byte("log line one\nlog line two\n"))
	_ = g.Close()
	h, got, r := one(t, "server.log.gz", "application/gzip", b.Bytes())
	if len(r.Notes) != 0 || !strings.Contains(h.Get("Content-Disposition"), "server.log.gz") {
		t.Errorf("%v %+v", h, r.Notes)
	}
	if g, err := gzip.NewReader(bytes.NewReader(got)); err != nil {
		t.Error(err)
	} else if d, _ := io.ReadAll(g); string(d) != "log line one\nlog line two\n" {
		t.Errorf("%q", d)
	}
}

// An ordinary tar.gz of documents passes with no note.
func TestR1OrdinaryTarStillPasses(t *testing.T) {
	in := tarOf(t, true, "report/summary.txt", "All good", "report/data.csv", "a,b\n1,2\n")
	_, got, r := one(t, "report.tgz", "application/gzip", in)
	if len(r.Notes) != 0 {
		t.Fatalf("%+v", r.Notes)
	}
	if m := tarFiles(t, got, true); m["report/summary.txt"] != "All good" || m["report/data.csv"] != "a,b\n1,2\n" {
		t.Errorf("%v", m)
	}
	// An ordinary PDF still passes unchanged, also inside a zip.
	good := jsPDF("", "[3 0 R/Fit]")
	if _, got, r := one(t, "a.pdf", "application/pdf", good); !bytes.Equal(got, good) || len(r.Notes) != 0 {
		t.Errorf("%+v", r.Notes)
	}
}

// A tar whose first file is a PDF is an ordinary tar: it is written again,
// with the PDF cleaned.
func TestR1TarWithAPDFFirst(t *testing.T) {
	pdfIn := jsPDF("", jsAct)
	_, got, r := one(t, "docs.tar", "application/x-tar", tarOf(t, false, "invoice.pdf", string(pdfIn), "a.txt", "hi"))
	m := tarFiles(t, got, false)
	if len(r.Withheld()) != 0 || strings.Contains(m["invoice.pdf"], "/JavaScript") || m["a.txt"] != "hi" {
		t.Errorf("%+v %v", r.Notes, len(m))
	}
}
