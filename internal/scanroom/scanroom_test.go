package scanroom

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"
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
	for _, bad := range [][]byte{nil, {4}, {0, 0, 0}, {0, 0, 61}, {0, 0, 1, 0, 0, 0, 5}, {0, 0, 1, 255, 255, 0, 1}, answer([2]int{5, 5})[:20]} {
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

// A batch that takes too long ends with ErrLate, from the room's own clock
// and from ours, also when a child of the command still holds the pipes.
func TestBatchTime(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	late := func(t *testing.T, command string) {
		start := time.Now()
		r, err := Open(context.Background(), command)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.PDF("pdf", []byte("x")); !errors.Is(err, ErrLate) {
			t.Fatalf("got %v", err)
		}
		_ = r.Close()
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("it took %v", d)
		}
	}
	t.Run("room", func(t *testing.T) {
		t.Setenv("SCANROOM_TEST_CMD", py+" -Ic __import__('time').sleep(30)")
		t.Setenv("SCANROOM_TEST_BATCH", "1")
		late(t, py+" -I ../../scanroom/serve.py")
	})
	t.Run("ours", func(t *testing.T) {
		old := batchFor
		batchFor = 500 * time.Millisecond
		defer func() { batchFor = old }()
		f := filepath.Join(t.TempDir(), "room.sh")
		if err := os.WriteFile(f, []byte("#!/bin/sh\nsleep 30\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		late(t, f)
	})
}

// When the time is up or it is told to stop, serve.py removes its container.
func TestNoContainerIsLeftBehind(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	for _, how := range []string{"time", "signal"} {
		dir := t.TempDir()
		log := filepath.Join(dir, "log")
		docker := "#!/bin/sh\necho \"$*\" >>" + log + "\n[ \"$1\" = rm ] || exec sleep 30\n"
		if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(docker), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(py, "-I", "../../scanroom/serve.py")
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		if how == "time" {
			cmd.Env = append(cmd.Env, "SCANROOM_TEST_BATCH=1")
		}
		cmd.Stdin = bytes.NewReader(append([]byte{3}, "pdf\x00\x00\x00\x01x"...))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if how == "signal" {
			for i := 0; i < 100; i++ {
				if b, _ := os.ReadFile(log); len(b) > 0 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		_ = cmd.Wait()
		b, _ := os.ReadFile(log)
		name := regexp.MustCompile(`--name=(az-\w+)`).FindSubmatch(b)
		if name == nil || !bytes.Contains(b, append([]byte("rm -f "), name[1]...)) {
			t.Errorf("%s: %s", how, b)
		}
	}
}

// A room that a document took over can answer with the largest pages it
// may. The safe copy is refused as too big once it passes maxPDF, the rest of
// that answer is read and thrown away, and the next document still reads.
func TestTooBigAnswerKeepsTheSession(t *testing.T) {
	old := maxPDF
	maxPDF = 1 << 10
	defer func() { maxPDF = old }()
	noise := func(w, h int) []byte {
		b := []byte{0, 0, 2}
		for p := 0; p < 2; p++ {
			b = append(b, byte(w>>8), byte(w), byte(h>>8), byte(h))
			px := make([]byte, 3*w*h)
			for i := range px {
				px[i] = byte(i*7919 + p*31 + i/3)
			}
			b = append(b, px...)
		}
		return b
	}
	stream := bytes.NewReader(append(noise(120, 120), answer([2]int{4, 4})...))
	if _, err := pdf(stream); !errors.Is(err, ErrTooBig) {
		t.Fatalf("got %v, want ErrTooBig", err)
	}
	maxPDF = old
	if b, err := pdf(stream); err != nil || !bytes.HasPrefix(b, []byte("%PDF-1.4")) {
		t.Fatalf("the next document did not read: %v", err)
	}
}
