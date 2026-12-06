package server

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/relay"
)

type okRelay struct{}

func (okRelay) Handle(context.Context, string, string, []byte) (relay.Result, error) {
	return relay.Forwarded, nil
}

// Unsigned posts that trickle a byte at a time must not hold more of the
// budget than the memory they use, so signed mail still gets through.
func TestTricklingPostsCannotFillTheBudget(t *testing.T) {
	s := &Server{Secret: []byte("0123456789abcdef0123456789abcdef"), Relay: okRelay{}}
	ts := httptest.NewServer(s.Routes())
	defer ts.Close()
	var conns []net.Conn
	for range 40 {
		c, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
		fmt.Fprintf(c, "POST /inbound HTTP/1.1\r\nHost: x\r\nX-AliasZero-Timestamp: %d\r\nX-AliasZero-To: support@example.com\r\nX-AliasZero-Signature: %064d\r\nContent-Length: 1000000\r\n\r\n", time.Now().Unix(), 0)
	}
	for range 200 {
		for _, c := range conns {
			c.Write([]byte("x"))
		}
		time.Sleep(3 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	s.mu.Lock()
	held := s.held
	s.mu.Unlock()
	if held > UnverifiedBytes/10 {
		t.Fatalf("8000 trickled bytes hold %d of %d budget bytes", held, int64(UnverifiedBytes))
	}
	body := []byte(strings.Repeat("a", 16<<20))
	when := strconv.FormatInt(time.Now().Unix(), 10)
	req, _ := http.NewRequest("POST", ts.URL+"/inbound", bytes.NewReader(body))
	req.Header.Set("X-AliasZero-Timestamp", when)
	req.Header.Set("X-AliasZero-From", "a@b.example")
	req.Header.Set("X-AliasZero-To", "support@example.com")
	req.Header.Set("X-AliasZero-Signature", Sign(s.Secret, when, "a@b.example", "support@example.com", body))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("signed 16 MiB mail got HTTP %d while slow posts were open", res.StatusCode)
	}
}
