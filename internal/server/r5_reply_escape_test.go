package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// A refusal's reason can carry text from the mail. It is escaped as HTML
// inside the JSON too, so no reader can take the answer for a page.
func TestReplyEscapesReasonsAsHTML(t *testing.T) {
	rec := httptest.NewRecorder()
	(&Server{}).reply(rec, 422, map[string]string{"reject": `<script>x</script> & "q" can't`})
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if want := `&lt;script&gt;x&lt;/script&gt; &amp; "q" can't`; got["reject"] != want {
		t.Fatalf("reason %q, want %q", got["reject"], want)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("no nosniff")
	}
}
