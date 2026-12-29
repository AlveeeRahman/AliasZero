package safecopy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

type rig struct {
	k      *Keeper
	st     *store.Store
	rec    *pqc.RecipientKey
	signer *pqc.SigningKey
	clock  time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	key, err := seal.ParseKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	sl, err := seal.New(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	rec, err := pqc.NewRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := pqc.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{st: st, rec: rec, signer: signer, clock: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	r.k = &Keeper{Dir: filepath.Join(t.TempDir(), "safe"), To: rec.Public(), Signer: signer, Index: st,
		Now: func() time.Time { return r.clock }, Free: func(string) (uint64, bool) { return 1 << 40, true }}
	return r
}

const raw = "From: Customer <customer@example.com>\r\nX-AliasZero-Auth-Results: mx.example; dkim=pass\r\nSubject: order 1234\r\n\r\nWhere is my order?\r\n"

func forward() Copy {
	return Copy{Kind: KindForward, Stage: StageReceived, Reason: ReasonWaiting, EnvFrom: "customer@example.com",
		Rcpt: "support@example.org", Raw: []byte(raw)}
}

func TestSaveSealsSignsAndOpens(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	id, err := r.k.Save(ctx, forward(), "key one")
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(r.k.Path(id))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"customer@example.com", "order 1234", "Where is my order"} {
		if bytes.Contains(file, []byte(s)) {
			t.Fatalf("the sealed file holds %q in the clear", s)
		}
	}
	if ents, _ := os.ReadDir(filepath.Join(r.k.Dir, "tmp")); len(ents) != 0 {
		t.Fatalf("tmp/ holds %d files after a write", len(ents))
	}
	if fi, _ := os.Stat(r.k.Path(id)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", fi.Mode().Perm())
	}
	c, err := Open(file, id, r.rec, r.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != id || c.Kind != KindForward || c.EnvFrom != "customer@example.com" || !c.Created.Equal(r.clock) {
		t.Fatalf("opened %+v", c)
	}
	// The relay's private field never goes into a copy.
	if bytes.Contains(c.Raw, []byte("X-AliasZero-Auth-Results")) || !bytes.Contains(c.Raw, []byte("Where is my order?")) {
		t.Fatalf("raw %q", c.Raw)
	}
	if _, err := Open(file, "0000000000000000", r.rec, r.signer.Public()); err == nil {
		t.Fatal("a copy opened under another copy's name")
	}
	other, _ := pqc.NewSigningKey()
	if _, err := Open(file, id, r.rec, other.Public()); err == nil {
		t.Fatal("a copy checked against another server's key opened")
	}
	bad := bytes.Clone(file)
	bad[len(bad)-10] ^= 1
	if _, err := Open(bad, id, r.rec, r.signer.Public()); err == nil {
		t.Fatal("a changed copy opened")
	}
	otherRec, _ := pqc.NewRecipientKey()
	if _, err := Open(file, id, otherRec, r.signer.Public()); err == nil {
		t.Fatal("another recovery key opened the copy")
	}
	if _, _, err := Decode([]byte("not a copy")); !errors.Is(err, ErrNotCopy) {
		t.Fatalf("junk: %v", err)
	}
}

func TestOneCopyPerMail(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a, err := r.k.Save(ctx, forward(), "key one")
	if err != nil {
		t.Fatal(err)
	}
	// The sending server's retry fails the same way: the same copy, counted.
	b, err := r.k.Save(ctx, forward(), "key one")
	if err != nil || b != a {
		t.Fatalf("retry: %q %v", b, err)
	}
	row, _ := r.st.SafeCopyByID(ctx, a)
	if row.Tries != 2 {
		t.Fatalf("tries %d", row.Tries)
	}
	// Then it is refused for good, and its answer was lost: the copy itself
	// stays as it was kept, and the row has the new reason and the mark.
	before, _ := os.ReadFile(r.k.Path(a))
	c := forward()
	c.Reason, c.MaybeSent = ReasonRefused, true
	if b, err = r.k.Save(ctx, c, "key one"); err != nil || b != a {
		t.Fatalf("new reason: %q %v", b, err)
	}
	after, _ := os.ReadFile(r.k.Path(a))
	if !bytes.Equal(before, after) {
		t.Fatal("a kept copy was written again")
	}
	row, _ = r.st.SafeCopyByID(ctx, a)
	if row.Reason != ReasonRefused || !row.MaybeSent || row.Tries != 3 {
		t.Fatalf("row after a new reason: %+v", row)
	}
	r.k.Save(ctx, forward(), "key one")
	if row, _ = r.st.SafeCopyByID(ctx, a); !row.MaybeSent {
		t.Fatal("the maybe-sent mark was cleared")
	}
	if n, _, _, _ := r.st.SafeTotals(ctx); n != 1 {
		t.Fatalf("%d copies of one mail", n)
	}
	// A later try that goes through removes it.
	r.k.Delivered(ctx, "key one")
	if _, err := os.Stat(r.k.Path(a)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file after delivery: %v", err)
	}
	if n, _, _, _ := r.st.SafeTotals(ctx); n != 0 {
		t.Fatalf("%d rows after delivery", n)
	}
	r.k.Delivered(ctx, "never kept")
}

func TestFullFolderKeepsNothingAndDeletesNothing(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	first, err := r.k.Save(ctx, forward(), "first")
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(r.k.Path(first))
	r.k.MaxBytes = fi.Size() + 100
	if _, err := r.k.Save(ctx, forward(), "second"); !errors.Is(err, ErrFull) {
		t.Fatalf("over the size limit: %v", err)
	}
	r.k.MaxBytes = 0
	r.k.Free = func(string) (uint64, bool) { return MinFree, true }
	if _, err := r.k.Save(ctx, forward(), "third"); !errors.Is(err, ErrFull) {
		t.Fatalf("disk nearly full: %v", err)
	}
	if _, err := os.Stat(r.k.Path(first)); err != nil {
		t.Fatal("the first copy was deleted to make room")
	}
	if ents, _ := os.ReadDir(filepath.Join(r.k.Dir, "new")); len(ents) != 1 {
		t.Fatalf("%d files", len(ents))
	}
}

func TestPruneByAge(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.k.Keep = 24 * time.Hour
	old, _ := r.k.Save(ctx, forward(), "old")
	r.clock = r.clock.Add(20 * time.Hour)
	young, _ := r.k.Save(ctx, forward(), "young")
	stale := filepath.Join(r.k.Dir, "tmp", "left.1")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(stale, r.clock.Add(-37*time.Hour), r.clock.Add(-37*time.Hour))
	r.clock = r.clock.Add(5 * time.Hour)
	if n := r.k.Prune(ctx); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if _, err := os.Stat(r.k.Path(old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old copy kept")
	}
	if _, err := os.Stat(r.k.Path(young)); err != nil {
		t.Fatal("young copy removed")
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a stopped write left in tmp/ was kept")
	}
}

func TestDropAndUnknown(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	id, _ := r.k.Save(ctx, forward(), "k")
	if err := r.k.Drop(ctx, "ffffffffffffffff"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	if err := r.k.Drop(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.k.Path(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("file kept")
	}
}

func secret(t *testing.T) (string, []byte) {
	b := make([]byte, 32)
	rand.Read(b)
	s := "whsec_" + base64.StdEncoding.EncodeToString(b)
	k, err := ParseSecret(s)
	if err != nil {
		t.Fatal(err)
	}
	return s, k
}

func TestParseSecret(t *testing.T) {
	_, k := secret(t)
	if len(k) != 32 {
		t.Fatal(len(k))
	}
	for _, bad := range []string{"", "abc", "whsec_", "whsec_!!!", "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 65))} {
		if _, err := ParseSecret(bad); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
}

func TestRetrySchedule(t *testing.T) {
	want := []time.Duration{5 * time.Second, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 5 * time.Hour,
		10 * time.Hour, 14 * time.Hour, 20 * time.Hour, 24 * time.Hour}
	for i, w := range want {
		if got, ok := RetryAfter(i + 1); !ok || got != w {
			t.Errorf("after %d tries: %v %v", i+1, got, ok)
		}
	}
	if _, ok := RetryAfter(len(want) + 1); ok {
		t.Error("the schedule never ends")
	}
	if _, ok := RetryAfter(0); ok {
		t.Error("RetryAfter(0)")
	}
}

type endpoint struct {
	mu     sync.Mutex
	status int
	got    []http.Header
	bodies [][]byte
	key    []byte
	bad    int
}

func (e *endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	e.mu.Lock()
	defer e.mu.Unlock()
	if !Verify(e.key, r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature"), body) {
		e.bad++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	e.got = append(e.got, r.Header.Clone())
	e.bodies = append(e.bodies, body)
	w.WriteHeader(e.status)
}

func TestPostSignedCopies(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	_, key := secret(t)
	ep := &endpoint{status: http.StatusNoContent, key: key}
	srv := httptest.NewTLSServer(ep)
	defer srv.Close()
	r.k.Post = &Poster{URL: srv.URL + "/aliaszero", Secret: key, Client: srv.Client()}
	id, err := r.k.Save(ctx, forward(), "k")
	if err != nil {
		t.Fatal(err)
	}
	if n := r.k.PostDue(ctx); n != 1 {
		t.Fatalf("posted %d", n)
	}
	if ep.bad != 0 || len(ep.got) != 1 {
		t.Fatalf("bad %d got %d", ep.bad, len(ep.got))
	}
	h := ep.got[0]
	if h.Get("webhook-id") != id || h.Get("Content-Type") != "application/octet-stream" || h.Get("webhook-timestamp") == "" {
		t.Fatalf("headers %v", h)
	}
	file, _ := os.ReadFile(r.k.Path(id))
	if !bytes.Equal(ep.bodies[0], file) {
		t.Fatal("the endpoint got something other than the sealed file")
	}
	// What the endpoint holds opens with the offline key, and only with it.
	if c, err := Open(ep.bodies[0], id, r.rec, r.signer.Public()); err != nil || !bytes.Contains(c.Raw, []byte("Where is my order?")) {
		t.Fatalf("posted copy: %v", err)
	}
	if row, _ := r.st.SafeCopyByID(ctx, id); row.Post != store.SafePostDone {
		t.Fatalf("post state %q", row.Post)
	}
	if n := r.k.PostDue(ctx); n != 0 {
		t.Fatal("posted twice")
	}
	// A wrong secret is refused by the endpoint and counted as a failure.
	if Verify(key, id, "1", "v1,AAAA", file) {
		t.Fatal("a made-up signature verified")
	}
}

func TestPostOnlyRemovesTheLocalFile(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	_, key := secret(t)
	srv := httptest.NewTLSServer(&endpoint{status: http.StatusOK, key: key})
	defer srv.Close()
	r.k.Post = &Poster{URL: srv.URL, Secret: key, Client: srv.Client()}
	r.k.PostOnly = true
	id, _ := r.k.Save(ctx, forward(), "k")
	if n := r.k.PostDue(ctx); n != 1 {
		t.Fatalf("posted %d", n)
	}
	if _, err := os.Stat(r.k.Path(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the local file stayed with post only")
	}
	if n, b, _, _ := r.st.SafeTotals(ctx); n != 1 || b != 0 {
		t.Fatalf("rows %d bytes %d", n, b)
	}
}

func TestPostRetriesAndStops(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	_, key := secret(t)
	ep := &endpoint{status: http.StatusServiceUnavailable, key: key}
	srv := httptest.NewTLSServer(ep)
	defer srv.Close()
	r.k.Post = &Poster{URL: srv.URL, Secret: key, Client: srv.Client()}
	id, _ := r.k.Save(ctx, forward(), "k")
	r.k.PostDue(ctx)
	row, _ := r.st.SafeCopyByID(ctx, id)
	if row.Post != store.SafePostPending || row.PostTry != 1 || !row.PostNext.Equal(r.clock.Add(5*time.Second)) {
		t.Fatalf("after one failure: %+v", row)
	}
	// Not due yet: nothing is sent.
	if r.k.PostDue(ctx); len(ep.got) != 1 {
		t.Fatalf("posted before its time: %d", len(ep.got))
	}
	for i := 0; i < 20; i++ {
		r.clock = r.clock.Add(25 * time.Hour)
		r.k.PostDue(ctx)
	}
	row, _ = r.st.SafeCopyByID(ctx, id)
	if row.Post != store.SafePostStopped || row.PostTry != 10 {
		t.Fatalf("after the schedule: %+v", row)
	}
	if len(ep.got) != 10 {
		t.Fatalf("%d posts, want the first try and 9 retries", len(ep.got))
	}
	// Every retry has the same webhook-id, so the endpoint can drop a repeat.
	for _, h := range ep.got {
		if h.Get("webhook-id") != id {
			t.Fatal("the id changed between tries")
		}
	}
	if _, err := os.Stat(r.k.Path(id)); err != nil {
		t.Fatal("the copy left this server though the endpoint never took it")
	}
}

func TestGoneStopsPosting(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	_, key := secret(t)
	srv := httptest.NewTLSServer(&endpoint{status: http.StatusGone, key: key})
	defer srv.Close()
	r.k.Post = &Poster{URL: srv.URL, Secret: key, Client: srv.Client()}
	r.k.PostOnly = true
	var notes []string
	r.k.Notify = func(_ context.Context, kind, _, _ string) { notes = append(notes, kind) }
	id, _ := r.k.Save(ctx, forward(), "k")
	second, _ := r.k.Save(ctx, forward(), "k2")
	if n := r.k.PostDue(ctx); n != 0 {
		t.Fatalf("taken %d", n)
	}
	// The whole endpoint is off now, not only that copy.
	if !EndpointGone(r.k.Dir, srv.URL) {
		t.Fatal("410 not recorded")
	}
	for _, x := range []string{id, second} {
		if row, _ := r.st.SafeCopyByID(ctx, x); row.Post != store.SafePostPending {
			t.Fatalf("after 410: %q", row.Post)
		}
		if _, err := os.Stat(r.k.Path(x)); err != nil {
			t.Fatal("a copy left this server after a 410")
		}
	}
	r.clock = r.clock.Add(time.Hour)
	if n := r.k.PostDue(ctx); n != 0 {
		t.Fatal("posted after a 410")
	}
	if len(notes) != 1 || notes[0] != "safe-gone" {
		t.Fatalf("notes %v", notes)
	}
	// A new URL is posted to again, and so is the old one once cleared.
	if EndpointGone(r.k.Dir, srv.URL+"/new") {
		t.Fatal("another URL counts as gone")
	}
	if err := ClearGone(r.k.Dir); err != nil || EndpointGone(r.k.Dir, srv.URL) {
		t.Fatalf("clear: %v", err)
	}
}

// An endpoint that is down costs three tries a round, not one per copy.
func TestPostStopsAfterThreeFailuresInARow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	_, key := secret(t)
	ep := &endpoint{status: http.StatusBadGateway, key: key}
	srv := httptest.NewTLSServer(ep)
	defer srv.Close()
	r.k.Post = &Poster{URL: srv.URL, Secret: key, Client: srv.Client()}
	for i := 0; i < 6; i++ {
		r.k.Save(ctx, forward(), fmt.Sprint("k", i))
	}
	r.k.PostDue(ctx)
	if len(ep.got) != 3 {
		t.Fatalf("%d posts in one round", len(ep.got))
	}
}

// A copy file with no row, older than the keep time, is left by a crash
// between the write and the row, and the cleanup removes it.
func TestPruneRemovesFilesWithoutARow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.k.Keep = 24 * time.Hour
	kept, _ := r.k.Save(ctx, forward(), "k")
	orphan := filepath.Join(r.k.Dir, "new", "00000000000000aa"+Ext)
	other := filepath.Join(r.k.Dir, "new", "README")
	os.WriteFile(orphan, []byte("x"), 0o600)
	os.WriteFile(other, []byte("x"), 0o600)
	old := r.clock.Add(-48 * time.Hour)
	os.Chtimes(orphan, old, old)
	os.Chtimes(other, old, old)
	os.Chtimes(r.k.Path(kept), old, old) // its row is young
	r.k.Prune(ctx)
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan kept")
	}
	for _, p := range []string{other, r.k.Path(kept)} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed", p)
		}
	}
}

type failDrop struct{ *store.Store }

func (failDrop) DropSafeCopy(context.Context, string) error { return errors.New("disk is read-only") }

// A copy that can't be removed does not hold the cleanup in a loop.
func TestPruneStopsWhenACopyCanNotBeRemoved(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.k.Keep = time.Hour
	for i := 0; i < 201; i++ {
		r.k.Save(ctx, forward(), fmt.Sprint("k", i))
	}
	r.clock = r.clock.Add(2 * time.Hour)
	r.k.Index = failDrop{r.st}
	done := make(chan int, 1)
	go func() { done <- r.k.Prune(ctx) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("prune did not stop")
	}
}

// A crafted copy can't name a path or an unknown kind.
func TestOpenRefusesACraftedCopy(t *testing.T) {
	r := newRig(t)
	for _, c := range []Copy{
		{ID: "../../x", Kind: KindForward, Stage: StageReceived, Reason: ReasonWaiting},
		{ID: "0123456789abcdef", Kind: "other", Stage: StageReceived, Reason: ReasonWaiting},
		{ID: "0123456789abcdef", Kind: KindForward, Stage: "x", Reason: ReasonWaiting},
		{ID: "0123456789abcdef", Kind: KindForward, Stage: StageReceived, Reason: "x"},
	} {
		file, err := r.k.seal(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(file, "", r.rec, r.signer.Public()); err == nil {
			t.Errorf("opened %+v", c)
		}
	}
}

func TestNotesWhenFullAndDaily(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	var notes []string
	r.k.Notify = func(_ context.Context, kind, subject, text string) {
		if strings.Contains(subject+text, "customer@example.com") {
			t.Error("a note names an address")
		}
		notes = append(notes, kind)
	}
	r.k.Save(ctx, forward(), "a")
	r.k.summary(ctx)
	r.k.Free = func(string) (uint64, bool) { return 0, true }
	r.k.Save(ctx, forward(), "b")
	if len(notes) != 2 || notes[0] != "safe-summary" || notes[1] != "safe-full" {
		t.Fatalf("notes %v", notes)
	}
	// A customer past its share gets the share note, not the full one.
	r.k.Free = nil
	one, _ := r.k.Save(ctx, forward(), "probe")
	fi, _ := os.Stat(r.k.Path(one))
	r.k.MaxBytes = 25 * fi.Size() // two copies of the customer fit its tenth
	var texts []string
	r.k.Notify = func(_ context.Context, kind, _, text string) { notes, texts = append(notes, kind), append(texts, text) }
	for i := 0; i < 3; i++ {
		r.k.Save(ctx, forward(), fmt.Sprint("share ", i))
	}
	if notes[len(notes)-1] != "safe-share" || !strings.Contains(texts[len(texts)-1], "its share of the safe copy folder") {
		t.Fatalf("notes %v", notes)
	}
}

func TestSignMatchesTheSpecExample(t *testing.T) {
	// The test vector of the Standard Webhooks reference libraries
	// (libraries/go/webhook_test.go TestWebhookSign, and the PHP tests).
	key, err := ParseSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatal(err)
	}
	got := Sign(key, "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330", []byte(`{"test": 2432232314}`))
	if got != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Fatalf("got %s", got)
	}
	if !Verify(key, "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330", "v1,bm9wZQ== "+got, []byte(`{"test": 2432232314}`)) {
		t.Fatal("a list with the right signature second did not verify")
	}
	if strings.Contains(got, " ") {
		t.Fatal(got)
	}
}

// Copies saved at the same time stay under the size limit together.
func TestSavesAtOnceStayUnderTheLimit(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	one, _ := r.k.Save(ctx, forward(), "probe")
	fi, _ := os.Stat(r.k.Path(one))
	r.k.Drop(ctx, one)
	r.k.MaxBytes = 30 * fi.Size() // a tenth fits three for one address
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := forward()
			c.EnvFrom = fmt.Sprintf("c%d@customer.example", i%2)
			r.k.Save(ctx, c, fmt.Sprint("k", i))
		}(i)
	}
	wg.Wait()
	_, b, _, _ := r.st.SafeTotals(ctx)
	if b > r.k.MaxBytes/10*2 {
		t.Fatalf("%d bytes kept for two addresses, each may hold %d", b, r.k.MaxBytes/10)
	}
}

// A copy from the delivery queue keeps the relay's result field, which
// the direct sender turns into an ARC set when the mail is sent again.
func TestQueuedCopyKeepsTheResultField(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	c := forward()
	c.Kind, c.Stage, c.Reason = KindQueued, StageBuilt, ReasonGivenUp
	id, err := r.k.Save(ctx, c, "queued 1")
	if err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(r.k.Path(id))
	got, err := Open(file, id, r.rec, r.signer.Public())
	if err != nil || !bytes.Contains(got.Raw, []byte("X-AliasZero-Auth-Results")) {
		t.Fatalf("queued copy: %v", err)
	}
}

// Forwards that proved no sender domain fill only their own part of the
// folder, and the owner gets a note that says so. A proven customer of a
// domain the forged mail named still gets a copy.
func TestUnprovenForwardsKeepToTheirPart(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	one, _ := r.k.Save(ctx, forward(), "probe")
	fi, _ := os.Stat(r.k.Path(one))
	r.k.Drop(ctx, one)
	r.k.MaxBytes = 40 * fi.Size()
	var notes []string
	r.k.Notify = func(_ context.Context, kind, _, _ string) { notes = append(notes, kind) }
	kept := 0
	for i := 0; i < 40; i++ {
		c := forward()
		c.EnvFrom = fmt.Sprintf("a%d@made-up-%d.example", i, i)
		if _, err := r.k.Save(ctx, c, fmt.Sprint("forged ", i)); err == nil {
			kept++
		} else if !errors.Is(err, ErrFull) {
			t.Fatal(err)
		}
	}
	if kept == 0 || int64(kept) > r.k.MaxBytes/2/fi.Size() {
		t.Fatalf("%d unproven copies kept in a folder for 40", kept)
	}
	if len(notes) == 0 || notes[len(notes)-1] != "safe-unproven" {
		t.Fatalf("notes %v", notes)
	}
	c := forward()
	c.EnvFrom = "a1@made-up-1.example"
	c.Proven = store.SafeShare{Addr: "customer@example.com", Domain: "example.com"}
	if _, err := r.k.Save(ctx, c, "proven"); err != nil {
		t.Fatalf("a proven customer's copy: %v", err)
	}
}
