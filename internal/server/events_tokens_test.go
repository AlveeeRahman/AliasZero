package server

import (
	"context"
	"sync"
)

// testTokens records Mailgun tokens in memory, as the store does.
type testTokens struct {
	mu   sync.Mutex
	seen map[string]bool
}

func newTestTokens() *testTokens { return &testTokens{seen: map[string]bool{}} }

func (m *testTokens) FirstTime(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen[key] {
		return false, nil
	}
	m.seen[key] = true
	return true, nil
}

func (m *testTokens) Forget(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.seen, key)
	return nil
}
