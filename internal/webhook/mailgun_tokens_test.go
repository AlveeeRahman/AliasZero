package webhook

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// memTokens is Tokens in memory, for tests that need no database.
type memTokens struct {
	mu   sync.Mutex
	seen map[string]bool
	err  error
}

func newMemTokens() *memTokens { return &memTokens{seen: map[string]bool{}} }

func (m *memTokens) FirstTime(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return false, m.err
	}
	if m.seen[key] {
		return false, nil
	}
	m.seen[key] = true
	return true, nil
}

func (m *memTokens) Forget(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.seen, key)
	return nil
}

// Mailgun's tokens are kept in the database, so a restart does not let a
// captured request be replayed, and a failed request's token is forgotten
// there too, so Mailgun's retry is taken.
func TestMailgunTokensOutliveARestart(t *testing.T) {
	dataKey, _ := seal.ParseKey(seal.NewKeyHex())
	sl, err := seal.New(dataKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "w.db")
	st, err := store.Open(path, sl)
	if err != nil {
		t.Fatal(err)
	}
	key := []byte(hex.EncodeToString(randomBytes(16)))
	start := func(st *store.Store) *Receiver {
		r, err := New(Mailgun, testPassword, string(key), st)
		if err != nil {
			t.Fatal(err)
		}
		r.Now = func() time.Time { return testNow }
		return r
	}
	ctx := context.Background()
	body := mailgunBodyFor(t, key, fixture(t, "mailgun/failed-permanent.json"), strings.Repeat("r", 50), testNow)

	r := start(st)
	b, err := r.Receive(ctx, nil, body)
	if err != nil {
		t.Fatal(err)
	}
	b.Done(false)
	b, err = r.Receive(ctx, nil, body)
	if err != nil {
		t.Fatalf("retry after a failure: %v", err)
	}
	b.Done(true)

	st.Close()
	st, err = store.Open(path, sl)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := start(st).Receive(ctx, nil, body); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay after a restart: %v", err)
	}
}

// When the record of tokens can't be read, the request is answered as busy,
// so Mailgun tries again, and never taken without the check.
func TestMailgunWithoutItsTokenRecordIsBusy(t *testing.T) {
	key := hex.EncodeToString(randomBytes(16))
	tokens := newMemTokens()
	tokens.err = errors.New("database is locked")
	r, err := New(Mailgun, testPassword, key, tokens)
	if err != nil {
		t.Fatal(err)
	}
	r.Now = func() time.Time { return testNow }
	body := mailgunBodyFor(t, []byte(key), fixture(t, "mailgun/failed-permanent.json"), strings.Repeat("s", 50), testNow)
	if _, err := r.Receive(context.Background(), nil, body); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	if _, err := New(Mailgun, testPassword, key, nil); err == nil {
		t.Fatal("mailgun without a token record accepted")
	}
}
