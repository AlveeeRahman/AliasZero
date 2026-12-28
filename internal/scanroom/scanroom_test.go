package scanroom

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
)

func answer(pages ...[2]int) []byte {
	b := []byte{0, byte(len(pages) >> 8), byte(len(pages))}
	for _, p := range pages {
		b = append(b, byte(p[0]>>8), byte(p[0]), byte(p[1]>>8), byte(p[1]))
		b = append(b, bytes.Repeat([]byte{200, 100, 50}, p[0]*p[1])...)
	}
	return b
}

func TestPDF(t *testing.T) {
	b, err := pdf(bytes.NewReader(answer([2]int{30, 20}, [2]int{10, 40})))
	if err != nil || !bytes.HasPrefix(b, []byte("%PDF-1.4")) || bytes.Count(b, []byte("/Type/Page/")) != 2 {
		t.Fatal(err)
	}
	if _, err := pdf(bytes.NewReader([]byte{1})); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	if _, err := pdf(bytes.NewReader([]byte{2})); !errors.Is(err, ErrJammed) {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, {3}, {0, 0, 0}, {0, 0, 61}, {0, 0, 1, 0, 0, 0, 5}, {0, 0, 1, 255, 255, 0, 1}, answer([2]int{5, 5})[:20]} {
		if _, err := pdf(bytes.NewReader(bad)); err == nil || errors.Is(err, ErrFailed) {
			t.Errorf("%v accepted: %v", bad, err)
		}
	}
}

// The whole way with the real document readers, when this machine has them.
func TestDocuments(t *testing.T) {
	for _, c := range []string{"python3", "soffice", "pdftoppm"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skip("needs " + c)
		}
	}
	if exec.Command("python3", "-c", "import PIL").Run() != nil {
		t.Skip("needs Pillow")
	}
	t.Setenv("SCANROOM_TEST_CMD", "python3 -I ../../scanroom/convert.py")
	r, err := Open(context.Background(), "python3 -I ../../scanroom/serve.py")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PDF("pdf", []byte("not a PDF")); !errors.Is(err, ErrFailed) {
		t.Fatal("a broken document: ", err)
	}
	b, err := r.PDF("rtf", []byte(`{\rtf1\ansi Hello from the scan room\par}`))
	if err != nil || !bytes.HasPrefix(b, []byte("%PDF-1.4")) {
		t.Fatal(err)
	}
	if p := os.Getenv("SCANROOM_OUT"); p != "" {
		_ = os.WriteFile(p, b, 0o600)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

// serve.py tells a document it can't open from one that attacks the reader.
func TestAlarm(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	const read = "__import__('sys').stdin.buffer.read();"
	for script, want := range map[string]error{
		read + "__import__('os')._exit(3)":                                   ErrFailed,
		read + "__import__('os')._exit(125)":                                 ErrFailed,
		read + "__import__('os')._exit(4)":                                   ErrJammed,
		read + "__import__('os').abort()":                                    ErrJammed,
		read + "print('not_pages')":                                          ErrJammed,
		read + "__import__('sys').stdout.buffer.write(bytes([0,1,0,9,0,9]))": ErrJammed,
	} {
		t.Setenv("SCANROOM_TEST_CMD", py+" -Ic "+script)
		r, err := Open(context.Background(), py+" -I ../../scanroom/serve.py")
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ { // the session goes on after either
			if _, err := r.PDF("pdf", []byte("x")); !errors.Is(err, want) {
				t.Errorf("%s: %v, want %v", script, err, want)
			}
		}
		_ = r.Close()
	}
}

func FuzzAnswer(f *testing.F) {
	f.Add(answer([2]int{3, 2}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < 1<<16 {
			_, _ = pdf(bytes.NewReader(b))
		}
	})
}
