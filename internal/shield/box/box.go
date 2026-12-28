// Package box runs the mail cleaner in a process of its own.
//
// Reading mail that strangers built is the riskiest thing the relay does. In
// the box it can't take the relay down with it: a mail that makes the cleaner
// crash, run on without end or eat memory stops the box and nothing else. The
// box gets no settings, no keys and, where the kernel has Landlock, no files
// and no network either.
package box

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"os/exec"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/shield"
)

const (
	// Command is the hidden aliaszero command that Main serves.
	Command = "shield-box"

	timeLimit = 90 * time.Second // the cleaner itself gives up after 60
	waitLimit = 2 * time.Minute  // for the mails in front
	maxHead   = 8 << 20
	maxBody   = 200 << 20 // a 25 MB mail can grow when pictures are drawn again
)

var (
	// ErrStopped means the mail made the cleaner crash, hang or run out of
	// memory. Ordinary mail does not do that.
	ErrStopped = errors.New("the mail stopped the cleaner")
	// ErrNotStarted means the box itself does not work. The mail is not to
	// blame.
	ErrNotStarted = errors.New("the cleaner could not be started")
	// ErrBusy means other mails are still being cleaned. Try again later.
	ErrBusy = errors.New("the cleaner is busy, try again later")
)

// Box starts one cleaner process for each mail, one at a time, so a burst of
// large mails can't use up the memory of a small server.
type Box struct {
	path string
	args []string
	env  []string
	time time.Duration
	turn chan struct{}
}

// New returns a Box that runs the program at path with args.
func New(path string, args ...string) *Box {
	return &Box{path: path, args: args, time: timeLimit, turn: make(chan struct{}, 1),
		env: []string{"GOMEMLIMIT=192MiB", "GOMAXPROCS=1", "GOTRACEBACK=none"}}
}

type question struct {
	Header textproto.MIMEHeader
	Opt    shield.Options
	Body   int64
}

type answer struct {
	Header textproto.MIMEHeader
	Report *shield.Report // the documents' bytes follow the body
	Err    string
	Body   int64
	Docs   []int64
	Shut   bool // the box can't open files or connections
}

// Clean is shield.Clean in the box.
func (b *Box) Clean(ctx context.Context, h textproto.MIMEHeader, body []byte, opt shield.Options) (textproto.MIMEHeader, []byte, *shield.Report, error) {
	a, out, err := b.run(ctx, h, body, opt)
	if a.Report == nil {
		a.Report = &shield.Report{}
	}
	if err != nil {
		return nil, nil, a.Report, err
	}
	return a.Header, out, a.Report, nil
}

func (b *Box) run(ctx context.Context, h textproto.MIMEHeader, body []byte, opt shield.Options) (answer, []byte, error) {
	wait := time.NewTimer(waitLimit)
	defer wait.Stop()
	select {
	case b.turn <- struct{}{}:
		defer func() { <-b.turn }()
	case <-wait.C:
		return answer{}, nil, ErrBusy
	case <-ctx.Done():
		return answer{}, nil, ErrBusy
	}
	run, cancel := context.WithTimeout(ctx, b.time)
	defer cancel()
	cmd := exec.CommandContext(run, b.path, b.args...)
	cmd.Env, cmd.Dir, cmd.WaitDelay = b.env, "/", 2*time.Second
	var in bytes.Buffer
	if err := send(&in, question{Header: h, Opt: opt, Body: int64(len(body))}); err != nil {
		return answer{}, nil, fmt.Errorf("%w: %v", ErrNotStarted, err)
	}
	cmd.Stdin = io.MultiReader(&in, bytes.NewReader(body))
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return answer{}, nil, fmt.Errorf("%w: %v", ErrNotStarted, err)
	}
	if err := cmd.Start(); err != nil {
		return answer{}, nil, fmt.Errorf("%w: %v", ErrNotStarted, err)
	}
	a, out, err := receive(bufio.NewReader(pipe))
	if err != nil {
		cancel() // it answers nonsense or nothing, so it is not waited for
	}
	werr := cmd.Wait()
	switch {
	case ctx.Err() != nil:
		return answer{}, nil, ErrBusy // the relay is shutting down
	case errors.Is(run.Err(), context.DeadlineExceeded):
		return answer{}, nil, fmt.Errorf("%w: it was still running after %s", ErrStopped, b.time)
	case err != nil || werr != nil:
		return answer{}, nil, fmt.Errorf("%w: it crashed or ran out of memory", ErrStopped)
	case a.Err != "":
		return a, nil, fmt.Errorf("%w: %s", shield.ErrUnreadable, a.Err)
	}
	return a, out, nil
}

// Test cleans a small mail, to see that the box works on this machine. shut
// says whether files and network are out of its reach here.
func (b *Box) Test(ctx context.Context) (shut bool, err error) {
	h := textproto.MIMEHeader{"Content-Type": {"text/html; charset=utf-8"}}
	a, out, err := b.run(ctx, h, []byte("<p>hello</p>"), shield.Options{})
	if err == nil && !bytes.Contains(out, []byte("hello")) {
		err = errors.New("the cleaner lost the text of a test mail")
	}
	return a.Shut, err
}

// Main is the inside of the box: one mail in, one answer out. It returns the
// exit code.
func Main(r io.Reader, w io.Writer) int {
	shut := confine()
	in := bufio.NewReader(r)
	var q question
	if err := get(in, &q); err != nil || q.Body < 0 || q.Body > maxBody {
		return 2
	}
	body := make([]byte, q.Body)
	if _, err := io.ReadFull(in, body); err != nil {
		return 2
	}
	h, out, rep, err := shield.Clean(q.Header, body, q.Opt)
	if rep == nil {
		rep = &shield.Report{}
	}
	a := answer{Header: h, Report: rep, Body: int64(len(out)), Shut: shut}
	if err != nil {
		a.Err, a.Body, out = err.Error(), 0, nil
	}
	var docs [][]byte
	for i := range rep.Room {
		docs = append(docs, rep.Room[i].Data)
		a.Docs = append(a.Docs, int64(len(rep.Room[i].Data)))
		rep.Room[i].Data = nil
	}
	if send(w, a) != nil {
		return 2
	}
	for _, b := range append([][]byte{out}, docs...) {
		if _, err := w.Write(b); err != nil {
			return 2
		}
	}
	return 0
}

func receive(r io.Reader) (answer, []byte, error) {
	var a answer
	if err := get(r, &a); err != nil {
		return a, nil, err
	}
	if a.Report == nil || len(a.Docs) != len(a.Report.Room) {
		return a, nil, errors.New("the answer does not add up")
	}
	left := int64(maxBody)
	take := func(n int64) ([]byte, error) {
		if left -= n; n < 0 || left < 0 {
			return nil, errors.New("the answer is too large")
		}
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err
	}
	out, err := take(a.Body)
	for i := 0; err == nil && i < len(a.Docs); i++ {
		a.Report.Room[i].Data, err = take(a.Docs[i])
	}
	return a, out, err
}

// send writes v as its length and JSON. get reads it back.
func send(w io.Writer, v any) error {
	j, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(j) > maxHead {
		return errors.New("too large")
	}
	_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(j))), j...))
	return err
}

func get(r io.Reader, v any) error {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return err
	}
	l := binary.BigEndian.Uint32(n[:])
	if l > maxHead {
		return errors.New("too large")
	}
	j := make([]byte, l)
	if _, err := io.ReadFull(r, j); err != nil {
		return err
	}
	return json.Unmarshal(j, v)
}
