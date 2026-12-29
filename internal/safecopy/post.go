package safecopy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Poster sends each copy to the owner's own HTTPS endpoint, such as a
// WordPress route or a script on their VPS, signed the way Standard
// Webhooks asks (standardwebhooks.com): webhook-id is the copy's id, the
// same on every retry so the endpoint can drop a repeat, webhook-timestamp
// is Unix seconds, and webhook-signature is "v1," and the base64 HMAC-SHA256
// of "id.timestamp.body" with the secret. The body is the sealed file
// itself, so the endpoint never holds a copy it can read.
type Poster struct {
	URL    string
	Secret []byte // the decoded part after whsec_
	Client *http.Client
}

// Results of one post.
type PostResult int

const (
	PostFailed PostResult = iota // try again later
	PostTaken                    // a 2xx answer
	PostGone                     // 410: the endpoint asks for no more posts
)

// retryGaps is the example schedule in the Standard Webhooks spec, after
// the first try: about three days in all.
var retryGaps = []time.Duration{
	5 * time.Second, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 5 * time.Hour,
	10 * time.Hour, 14 * time.Hour, 20 * time.Hour, 24 * time.Hour,
}

// RetryAfter returns the wait before try n+1 after n failed tries, and false
// once the schedule is used up.
func RetryAfter(n int) (time.Duration, bool) {
	if n < 1 || n > len(retryGaps) {
		return 0, false
	}
	return retryGaps[n-1], true
}

// ParseSecret reads a Standard Webhooks secret: whsec_ and the base64 of 24
// to 64 random bytes.
func ParseSecret(v string) ([]byte, error) {
	b64, ok := strings.CutPrefix(strings.TrimSpace(v), "whsec_")
	if !ok {
		return nil, errors.New("must start with whsec_")
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("the part after whsec_ must be base64")
	}
	if len(key) < 24 || len(key) > 64 {
		return nil, errors.New("must hold 24 to 64 random bytes")
	}
	return key, nil
}

// Sign returns the webhook-signature value for one post.
func Sign(secret []byte, id, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(id + "." + ts + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Verify checks a webhook-signature header, which may hold several
// space-separated signatures, against one post, in constant time. It is
// what a receiving endpoint runs, and the tests use it.
func Verify(secret []byte, id, ts, header string, body []byte) bool {
	want := []byte(Sign(secret, id, ts, body))
	ok := false
	for _, s := range strings.Fields(header) {
		if hmac.Equal([]byte(s), want) {
			ok = true
		}
	}
	return ok
}

// Send posts one copy.
func (p *Poster) Send(ctx context.Context, id string, file []byte, now time.Time) PostResult {
	ts := strconv.FormatInt(now.Unix(), 10)
	// Standard Webhooks asks endpoints to answer within 15 to 30 seconds.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL, bytes.NewReader(file))
	if err != nil {
		return PostFailed
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "aliaszero-safe-copy/1")
	req.Header.Set("webhook-id", id)
	req.Header.Set("webhook-timestamp", ts)
	req.Header.Set("webhook-signature", Sign(p.Secret, id, ts, file))
	res, err := p.Client.Do(req)
	if err != nil {
		return PostFailed
	}
	io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	res.Body.Close()
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return PostTaken
	case res.StatusCode == http.StatusGone:
		return PostGone
	}
	return PostFailed
}
