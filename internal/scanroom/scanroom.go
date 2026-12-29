// Package scanroom sends documents to a locked room on another machine and
// gets pictures of their pages back.
//
// The room opens a document the way a person would and answers with nothing
// but pixels. This side reads plain numbers, checks every one, and builds a
// new PDF from the pictures. A document that takes over the room has no way
// to send anything but a picture, so it does not matter whether anyone has
// seen the attack before.
package scanroom

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const (
	maxPages = 60
	maxSide  = 2600
	maxSize  = 26 << 20
)

// batchFor is how long one session may take, with every document in it and
// the time the machine needs to start. serve.py stops a little earlier by
// itself, so it can clean up its container.
var batchFor = 20 * time.Minute

// ErrFailed means the room could not open this document.
var ErrFailed = errors.New("the document could not be opened")

// ErrJammed means the document made its reader crash or hang, or made the
// room answer nonsense. Ordinary documents do not do that.
var ErrJammed = errors.New("the document crashed or jammed its reader")

// ErrTooBig means the pictures of one document came to more than a mail
// can carry. The room's answer was read to its end, so the session goes on.
// Ordinary documents stay far below it; a room that a document took over
// can answer with the largest pages it may.
var ErrTooBig = errors.New("the safe copy of this document is too large")

// maxPDF bounds the safe copy of one document, so a room that answers with
// the largest pages it may can't make this side hold hundreds of megabytes.
var maxPDF = 32 << 20

// ErrDesync means the room answered for another document than the one it
// was sent, or sent more than it was asked for. A room that does so was
// taken over, and nothing it answered in this session is to be trusted.
// The session is over.
var ErrDesync = errors.New("the scan room answered for another document")

// idLen is the size of the number that binds an answer to its document.
const idLen = 8

// ErrLate means the time for the whole batch ran out while the room read
// this document. The session is over.
var ErrLate = errors.New("the time for this batch of documents ran out")

// Room is one session with the scan machine.
type Room struct {
	ctx    context.Context
	in     io.WriteCloser
	out    *bufio.Reader
	wait   func() error
	cancel context.CancelFunc
}

// Open runs the command that leads to the scan machine. The words of the
// command are split at spaces and no shell reads them.
func Open(ctx context.Context, command string) (*Room, error) {
	words := strings.Fields(command)
	if len(words) == 0 {
		return nil, errors.New("no scan room command")
	}
	ctx, cancel := context.WithTimeout(ctx, batchFor)
	cmd := exec.CommandContext(ctx, words[0], words[1:]...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Minute // time to switch the machine off
	// The command gets its own settings and none of AliasZero's secrets.
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "SCANROOM_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	// When the time is up nobody waits for an answer any more, also when a
	// child of the command, such as ssh, still holds the pipes.
	stop := context.AfterFunc(ctx, func() { _, _ = in.Close(), out.Close() })
	return &Room{ctx: ctx, in: in, out: bufio.NewReaderSize(out, 1<<16), wait: cmd.Wait, cancel: func() { stop(); cancel() }}, nil
}

// Close ends the session. Anything the room still sends is more than it
// was asked for, and Close reports ErrDesync.
func (r *Room) Close() error {
	_ = r.in.Close()
	extra, _ := io.Copy(io.Discard, io.LimitReader(r.out, 1<<20))
	err := r.wait()
	r.cancel()
	if extra > 0 {
		return errors.Join(fmt.Errorf("%w: %d bytes after the last answer", ErrDesync, extra), err)
	}
	return err
}

// PDF returns a new PDF with pictures of the document's pages. After
// ErrFailed or ErrJammed the next document can still be sent. After any other
// error, ErrLate included, the session is over.
func (r *Room) PDF(kind string, doc []byte) ([]byte, error) {
	b, err := r.read(kind, doc)
	if err != nil && !errors.Is(err, ErrFailed) && !errors.Is(err, ErrJammed) && errors.Is(r.ctx.Err(), context.DeadlineExceeded) {
		return nil, ErrLate
	}
	return b, err
}

func (r *Room) read(kind string, doc []byte) ([]byte, error) {
	if len(kind) == 0 || len(kind) > 16 || len(doc) == 0 || len(doc) > maxSize {
		return nil, ErrFailed
	}
	// Every document gets a new random number, which the answer must start
	// with. An answer that a room sent out of turn, such as a second one for
	// the document before, then can't be taken for this document's.
	id := make([]byte, idLen)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("scan room: %w", err)
	}
	head := append(bytes.Clone(id), byte(len(kind)))
	head = append(head, kind...)
	head = binary.BigEndian.AppendUint32(head, uint32(len(doc)))
	if _, err := r.in.Write(append(head, doc...)); err != nil {
		return nil, fmt.Errorf("scan room: %w", err)
	}
	got := make([]byte, idLen)
	if _, err := io.ReadFull(r.out, got); err != nil {
		return nil, fmt.Errorf("scan room: %w", err)
	}
	if subtle.ConstantTimeCompare(got, id) != 1 {
		return nil, ErrDesync
	}
	return pdf(r.out)
}

func pdf(in io.Reader) ([]byte, error) {
	var b [4]byte
	if _, err := io.ReadFull(in, b[:1]); err != nil {
		return nil, fmt.Errorf("scan room: %w", err)
	}
	if b[0] == 1 {
		return nil, ErrFailed
	}
	if b[0] == 2 {
		return nil, ErrJammed
	}
	if b[0] == 3 {
		return nil, ErrLate
	}
	if b[0] != 0 {
		return nil, errors.New("scan room: an answer that makes no sense")
	}
	if _, err := io.ReadFull(in, b[:2]); err != nil {
		return nil, fmt.Errorf("scan room: %w", err)
	}
	n := int(binary.BigEndian.Uint16(b[:2]))
	if n < 1 || n > maxPages {
		return nil, errors.New("scan room: an answer that makes no sense")
	}
	w := &writer{}
	w.raw("%PDF-1.4\n")
	kids := make([]string, n)
	for i := range kids {
		kids[i] = fmt.Sprintf("%d 0 R", 3+3*i)
	}
	w.obj(1, "<</Type/Catalog/Pages 2 0 R>>")
	w.obj(2, fmt.Sprintf("<</Type/Pages/Count %d/Kids[%s]>>", n, strings.Join(kids, " ")))
	size, tooBig := 0, false
	for i := 0; i < n; i++ {
		if _, err := io.ReadFull(in, b[:4]); err != nil {
			return nil, fmt.Errorf("scan room: %w", err)
		}
		wd, ht := int(binary.BigEndian.Uint16(b[:2])), int(binary.BigEndian.Uint16(b[2:]))
		if wd < 1 || wd > maxSide || ht < 1 || ht > maxSide {
			return nil, errors.New("scan room: an answer that makes no sense")
		}
		if tooBig {
			// Read the rest of the answer without keeping it, so the next
			// document starts at the right byte.
			if _, err := io.CopyN(io.Discard, in, int64(3*wd*ht)); err != nil {
				return nil, fmt.Errorf("scan room: %w", err)
			}
			continue
		}
		j, err := page(in, wd, ht)
		if err != nil {
			return nil, err
		}
		// 110 pixels to the inch, 72 points to the inch.
		if size += len(j); size > maxPDF {
			tooBig, w = true, nil
			continue
		}
		pw, ph := float64(wd)*72/110, float64(ht)*72/110
		id := 3 + 3*i
		w.obj(id, fmt.Sprintf("<</Type/Page/Parent 2 0 R/MediaBox[0 0 %.2f %.2f]/Resources<</XObject<</P %d 0 R>>>>/Contents %d 0 R>>", pw, ph, id+1, id+2))
		w.stream(id+1, fmt.Sprintf("/Type/XObject/Subtype/Image/Width %d/Height %d/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode", wd, ht), j)
		w.stream(id+2, "", []byte(fmt.Sprintf("q %.2f 0 0 %.2f 0 0 cm /P Do Q", pw, ph)))
	}
	if tooBig {
		return nil, ErrTooBig
	}
	return w.end(), nil
}

// page reads one page row by row, so only one page is in memory at a time.
func page(in io.Reader, w, h int) ([]byte, error) {
	m := image.NewRGBA(image.Rect(0, 0, w, h))
	row := make([]byte, 3*w)
	for y := 0; y < h; y++ {
		if _, err := io.ReadFull(in, row); err != nil {
			return nil, fmt.Errorf("scan room: %w", err)
		}
		p := m.Pix[y*m.Stride:]
		for x := 0; x < w; x++ {
			p[4*x], p[4*x+1], p[4*x+2], p[4*x+3] = row[3*x], row[3*x+1], row[3*x+2], 255
		}
	}
	var b bytes.Buffer
	err := jpeg.Encode(&b, m, &jpeg.Options{Quality: 80})
	return b.Bytes(), err
}

type writer struct {
	b    bytes.Buffer
	offs []int
}

func (w *writer) raw(s string) { w.b.WriteString(s) }

func (w *writer) mark(id int) {
	for len(w.offs) < id {
		w.offs = append(w.offs, 0)
	}
	w.offs[id-1] = w.b.Len()
}

func (w *writer) obj(id int, s string) {
	w.mark(id)
	fmt.Fprintf(&w.b, "%d 0 obj\n%s\nendobj\n", id, s)
}

func (w *writer) stream(id int, dict string, data []byte) {
	w.mark(id)
	fmt.Fprintf(&w.b, "%d 0 obj\n<<%s/Length %d>>\nstream\n", id, dict, len(data))
	w.b.Write(data)
	w.raw("\nendstream\nendobj\n")
}

func (w *writer) end() []byte {
	at := w.b.Len()
	fmt.Fprintf(&w.b, "xref\n0 %d\n0000000000 65535 f \n", len(w.offs)+1)
	for _, o := range w.offs {
		fmt.Fprintf(&w.b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&w.b, "trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(w.offs)+1, at)
	return w.b.Bytes()
}
