package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// A refusal's reason can carry text from the mail. The answer holds no raw
// <, > or &, is sent with nosniff, and decodes back to the reason as written.
func TestReplyKeepsHTMLOutOfTheAnswer(t *testing.T) {
	reason := `<script>x</script> & "q" can't`
	rec := httptest.NewRecorder()
	(&Server{}).reply(rec, 422, map[string]string{"reject": reason})
	body := rec.Body.Bytes()
	if bytes.ContainsAny(body, "<>&") {
		t.Fatalf("raw HTML characters in the answer: %s", body)
	}
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["reject"] != reason {
		t.Fatalf("reason %q, want %q", got["reject"], reason)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("no nosniff")
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type %q", ct)
	}
}
