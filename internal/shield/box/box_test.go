package box

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/shield"
)

// The test program plays the box: it is started again with one of these as
// its first argument.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case Command:
			os.Exit(Main(os.Stdin, os.Stdout))
		case "crash":
			_, _ = io.Copy(io.Discard, os.Stdin)
			panic("x")
		case "crash-early":
			os.Exit(1)
		case "hang":
			time.Sleep(time.Hour)
		case "spin":
			confine()
			for {
			}
		case "eat":
			confine()
			var all [][]byte
			for {
				b := make([]byte, 16<<20)
				for i := 0; i < len(b); i += 4096 {
					b[i] = 1
				}
				all = append(all, b)
			}
		case "nonsense":
			_, _ = os.Stdout.Write(bytes.Repeat([]byte{0xff}, 1<<20))
			os.Exit(0)
		case "look":
			shut := confine()
			_, file := os.ReadFile("/etc/passwd")
			c, port := net.DialTimeout("tcp", os.Args[2], time.Second)
			if c != nil {
				c.Close()
			}
			_ = send(os.Stdout, answer{Shut: shut, Report: &shield.Report{}, Header: textproto.MIMEHeader{
				"File": {errText(file)}, "Port": {errText(port)}, "Env": os.Environ()}})
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func errText(err error) string {
	if err == nil {
		return "open"
	}
	return err.Error()
}

func self(t *testing.T, args ...string) *Box {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return New(exe, args...)
}

var plain = textproto.MIMEHeader{"Content-Type": {"text/plain"}}

func TestBoxAnswersLikeTheCleaner(t *testing.T) {
	b := self(t, Command)
	if _, err := b.Test(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := textproto.MIMEHeader{"Content-Type": {"text/html; charset=utf-8"}}
	page := []byte(`<p>Dear team</p><script>x()</script><a href="https://example.com/a">here</a>`)
	wh, wb, wr, err := shield.Clean(h, page, shield.Options{})
	if err != nil {
		t.Fatal(err)
	}
	gh, gb, gr, err := b.Clean(t.Context(), h, page, shield.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if gh.Get("Content-Type") != wh.Get("Content-Type") || !bytes.Equal(gb, wb) || gr.Active != wr.Active || len(gr.Notes) != len(wr.Notes) || len(gr.Links) != len(wr.Links) {
		t.Errorf("the box answered\n%v %s %+v\nand the cleaner\n%v %s %+v", gh, gb, gr, wh, wb, wr)
	}
}

func TestBoxHandsOverDocuments(t *testing.T) {
	old := []byte(`{\rtf1 {\object\objdata 00}` + strings.Repeat("hello ", 20_000) + "}")
	h := textproto.MIMEHeader{"Content-Type": {`application/rtf; name="a.rtf"`}}
	_, _, rep, err := self(t, Command).Clean(t.Context(), h, old, shield.Options{Room: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Room) != 1 || !bytes.Equal(rep.Room[0].Data, old) {
		t.Errorf("room = %d documents, want the one document whole", len(rep.Room))
	}
}

func TestBoxSaysWhatIsWrongWithAMail(t *testing.T) {
	h := textproto.MIMEHeader{"Content-Type": {"text/plain"}, "Content-Transfer-Encoding": {"no-such-thing"}}
	_, _, want, err := shield.Clean(h, []byte("x"), shield.Options{})
	_, _, rep, berr := self(t, Command).Clean(t.Context(), h, []byte("x"), shield.Options{})
	if errors.Is(err, shield.ErrUnreadable) != errors.Is(berr, shield.ErrUnreadable) || errors.Is(berr, ErrStopped) || (rep == nil) != (want == nil) {
		t.Errorf("box: %v, cleaner: %v", berr, err)
	}
}

func TestAMailCanOnlyStopTheBox(t *testing.T) {
	for _, how := range []string{"crash", "crash-early", "hang", "spin", "eat", "nonsense"} {
		t.Run(how, func(t *testing.T) {
			b := self(t, how)
			b.time = 3 * time.Second
			start := time.Now()
			_, _, rep, err := b.Clean(t.Context(), plain, bytes.Repeat([]byte("a"), 3<<20), shield.Options{})
			if !errors.Is(err, ErrStopped) || rep == nil {
				t.Errorf("err = %v, want ErrStopped", err)
			}
			if d := time.Since(start); d > 15*time.Second {
				t.Errorf("it took %s", d)
			}
			// The next mail gets its turn.
			b.args = []string{Command}
			if _, err := b.Test(t.Context()); err != nil {
				t.Errorf("the next mail: %v", err)
			}
		})
	}
}

func TestABrokenBoxIsNotTheMailsFault(t *testing.T) {
	if _, _, _, err := New("/nowhere/aliaszero", Command).Clean(t.Context(), plain, []byte("x"), shield.Options{}); !errors.Is(err, ErrNotStarted) {
		t.Errorf("err = %v, want ErrNotStarted", err)
	}
}

func TestShutdownIsNotTheMailsFault(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, _, _, err := self(t, "hang").Clean(ctx, plain, []byte("x"), shield.Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("err = %v, want ErrBusy", err)
	}
}

func TestTheBoxSeesNoSecretsFilesOrNetwork(t *testing.T) {
	t.Setenv("ALIASZERO_SECRET", "do-not-pass-on")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, _, err := self(t, "look", l.Addr().String()).run(t.Context(), plain, nil, shield.Options{})
	if err != nil {
		t.Fatal(err)
	}
	h := a.Header
	if env := strings.Join(h["Env"], " "); strings.Contains(env, "ALIASZERO") || strings.Contains(env, "HOME=") {
		t.Errorf("the box was given %s", env)
	}
	t.Logf("shut: %v, file: %s, port: %s", a.Shut, h.Get("File"), h.Get("Port"))
	if a.Shut && (h.Get("File") == "open" || h.Get("Port") == "open") {
		t.Error("the box says it is shut and is not")
	}
}
