package server

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPipePolicyIsServedFresh(t *testing.T) {
	f := filepath.Join(t.TempDir(), "aliaszero.txt")
	os.WriteFile(f, []byte("version: AZ1\n"), 0o644)
	s := &Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), PipePolicies: map[string]string{"example.com": f}}
	h := s.Routes()
	get := func() (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/aliaszero.txt", nil))
		return w.Code, w.Body.String()
	}
	if code, body := get(); code != 200 || body != "version: AZ1\n" {
		t.Fatalf("%d %q", code, body)
	}
	os.WriteFile(f, []byte("version: AZ1\ndomain: example.com\n"), 0o644)
	if _, body := get(); body != "version: AZ1\ndomain: example.com\n" {
		t.Fatalf("a rewritten policy was not served: %q", body)
	}
	os.Remove(f)
	if code, _ := get(); code != 404 {
		t.Fatalf("missing policy: %d", code)
	}
	// Two domains: each host gets its own file, any other host none.
	g := filepath.Join(t.TempDir(), "second.txt")
	os.WriteFile(f, []byte("first\n"), 0o644)
	os.WriteFile(g, []byte("second\n"), 0o644)
	s = &Server{Log: s.Log, PipePolicies: map[string]string{"example.com": f, "second.example": g}}
	for host, want := range map[string]string{"aliaszero.example.com": "first\n", "aliaszero.second.example:443": "second\n", "other.example": "not found\n"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/.well-known/aliaszero.txt", nil)
		r.Host = host
		s.Routes().ServeHTTP(w, r)
		if w.Body.String() != want {
			t.Errorf("%s: %q", host, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	(&Server{}).Routes().ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/aliaszero.txt", nil))
	if w.Code != 404 {
		t.Fatalf("served with the pipe off: %d", w.Code)
	}
}
