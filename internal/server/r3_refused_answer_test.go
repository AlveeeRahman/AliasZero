package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A post refused before its body is read still gets its whole answer, and
// the connection closes right after it. Clients read the refusal's reason
// from the answer, so a cut answer turns a clear "bad signature" into a
// broken read.
func TestRefusedPostGetsItsWholeAnswer(t *testing.T) {
	h := agedConns(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"bad signature"}`)
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()
	for _, size := range []int{10, 200 << 10} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nContent-Length: "+itoa(size)+"\r\n\r\n"+strings.Repeat("a", size/2))
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		b, err := io.ReadAll(res.Body)
		if err != nil || !strings.Contains(string(b), "bad signature") {
			t.Fatalf("size %d: the answer was cut: %q %v", size, b, err)
		}
		if !res.Close {
			t.Fatalf("size %d: the connection should close after the answer", size)
		}
		c.Close()
	}
}

func itoa(n int) string {
	var b []byte
	for n > 0 || len(b) == 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
