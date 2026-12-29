package relay

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// dkimKeys is a set of DKIM keys and the TXT lookup that serves them.
type dkimKeys struct {
	t       *testing.T
	keys    map[string]*rsa.PrivateKey // "selector._domainkey.domain"
	lookups atomic.Int32
}

func newDKIMKeys(t *testing.T) *dkimKeys { return &dkimKeys{t: t, keys: map[string]*rsa.PrivateKey{}} }

func (k *dkimKeys) key(domain, selector string) *rsa.PrivateKey {
	name := selector + "._domainkey." + domain
	if key, ok := k.keys[name]; ok {
		return key
	}
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		k.t.Fatal(err)
	}
	k.keys[name] = key
	return key
}

func (k *dkimKeys) lookup(name string) ([]string, error) {
	k.lookups.Add(1)
	key, ok := k.keys[name]
	if !ok {
		return nil, errors.New("no such record")
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)}, nil
}

// sign adds one signature for domain, selector over the named fields.
func (k *dkimKeys) sign(raw []byte, domain, selector string, fields ...string) []byte {
	if len(fields) == 0 {
		fields = []string{"From", "To", "Subject", "Date", "Message-ID"}
	}
	var b bytes.Buffer
	if err := dkim.Sign(&b, bytes.NewReader(raw), &dkim.SignOptions{Domain: domain, Selector: selector, Signer: k.key(domain, selector), HeaderKeys: fields}); err != nil {
		k.t.Fatal(err)
	}
	return b.Bytes()
}

// headerBomb is the mail of /home/user/azlab/scratch-r3-mail/dk.py: one
// DKIM-Signature for domain (a real key, a correct bh=, a made-up b=) whose
// h= lists "a" k times, over n header fields "a:1".
func headerBomb(keys *dkimKeys, domain string, n, k int) []byte {
	keys.key(domain, "lab")
	body := "hi\r\n"
	sum := sha256.Sum256([]byte(body))
	var h strings.Builder
	h.WriteString("from")
	for i := 0; i < k; i++ {
		h.WriteString(":a")
		if i%16 == 15 {
			h.WriteString("\r\n\t")
		}
	}
	var b strings.Builder
	b.WriteString("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + domain + "; s=lab;\r\n\th=" + h.String() + ";\r\n\tbh=" +
		base64.StdEncoding.EncodeToString(sum[:]) + ";\r\n\tb=" + strings.Repeat("A", 172) + "\r\n")
	b.WriteString("From: Guess <support-team@" + domain + ">\r\nTo: reply+new.jane=gmail.example@example.com\r\nSubject: hi\r\n" +
		"Date: Tue, 29 Dec 2026 00:50:00 +0000\r\nMessage-ID: <r3-dk@" + domain + ">\r\n")
	b.WriteString(strings.Repeat("a:1\r\n", n))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n" + body)
	return []byte(b.String())
}

// r3-mail A: go-msgauth looks up each h= entry by scanning the whole header,
// so one signature with 32,000 h= entries over 32,000 fields cost seconds of
// CPU, and any stranger can send it to an owner route. A signature with an
// h= list far longer than any provider signs is refused before the library
// sees it, and the verifier sees only the fields the kept signatures name.
func TestR4DKIMHeaderPickerWorkIsBounded(t *testing.T) {
	keys := newDKIMKeys(t)
	for _, c := range []struct{ n, k int }{{32000, 32000}, {32000, maxSignedFields}, {200000, maxSignedFields - 1}} {
		raw := headerBomb(keys, "attacker.example", c.n, c.k)
		for _, from := range []string{"attacker.example", "victim.example"} {
			start := time.Now()
			_, err := verifyOwner(raw, from, keys.lookup)
			took := time.Since(start)
			t.Logf("n=%d h=%d header=%d bytes From domain %s: %v (%v)", c.n, c.k+1, headerLen(raw), from, took, err)
			if err == nil {
				t.Fatal("verified")
			}
			if took > 500*time.Millisecond {
				t.Errorf("n=%d h=%d From %s: verification took %v", c.n, c.k+1, from, took)
			}
		}
	}
	// The verifier is given a bounded number of fields, whatever the mail holds.
	in, _ := dkimInput(headerBomb(keys, "attacker.example", 32000, maxSignedFields-1), "attacker.example")
	fields := 0
	for _, l := range strings.Split(string(in[:headerLen(in)]), "\r\n") {
		if l != "" && l[0] != ' ' && l[0] != '\t' {
			fields++
		}
	}
	if fields > 2*maxSignedFields+maxAligned {
		t.Errorf("the verifier sees %d header fields", fields)
	}
}

// What real providers sign still verifies: a mail with many Received fields,
// an over-signed h= (each field named twice, RFC 6376 section 8.15) and the
// longest h= list allowed.
func TestR4DKIMBoundKeepsRealSignatures(t *testing.T) {
	keys := newDKIMKeys(t)
	raw := []byte(crlf(strings.Repeat("Received: from relay.example by mx.example; Mon, 30 Nov 2026 07:00:00 +0000\n", 3000) +
		"From: Owner <owner@gmail.example>\nTo: reply+abcdefghijklmnopqrst@example.com\nSubject: hi\nDate: Mon, 30 Nov 2026 07:00:00 +0000\n" +
		"Message-ID: <o1@gmail.example>\nMIME-Version: 1.0\nContent-Type: text/plain\n\nhello\n"))
	over := []string{"From", "From", "To", "To", "Subject", "Subject", "Date", "Date", "Message-ID", "Message-ID", "Received", "Received", "Received"}
	signed := keys.sign(raw, "gmail.example", "s1", over...)
	if _, err := verifyOwner(signed, "gmail.example", keys.lookup); err != nil {
		t.Fatalf("over-signed mail: %v", err)
	}
	long := []string{"From", "To", "Subject", "Date", "Message-ID"}
	for len(long) < maxSignedFields {
		long = append(long, fmt.Sprintf("X-Unused-%d", len(long)))
	}
	signed = keys.sign(raw, "gmail.example", "s1", long...)
	if _, err := verifyOwner(signed, "gmail.example", keys.lookup); err != nil {
		t.Fatalf("h= with %d entries: %v", len(long), err)
	}
	// One more entry is past the bound, and the reason says so.
	signed = keys.sign(raw, "gmail.example", "s1", append(long, "X-One-More")...)
	_, err := verifyOwner(signed, "gmail.example", keys.lookup)
	if err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("h= with %d entries: %v", len(long)+1, err)
	}
	// A signature with a tag list far past what RFC 6376 defines is refused too.
	var tags strings.Builder
	for i := 0; i < maxSignatureTags; i++ {
		fmt.Fprintf(&tags, " x%d=y;", i)
	}
	padded := bytes.Replace(keys.sign(raw, "gmail.example", "s1"), []byte("DKIM-Signature:"), []byte("DKIM-Signature:"+tags.String()), 1)
	if _, err := verifyOwner(padded, "gmail.example", keys.lookup); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("tag list of %d tags: %v", maxSignatureTags, err)
	}
}

// r3-mail B: with more signatures than maxSignatures, the mail was passed
// on whole and the library verified five of them before it gave up. Over
// the cap, only aligned signatures, at most maxAligned, are verified, and an
// owner's signature among them still counts.
func TestR4ManySignaturesVerifyOnlyTheAlignedOnes(t *testing.T) {
	keys := newDKIMKeys(t)
	raw := []byte(crlf("From: eve@attacker.example\nTo: reply+abcdefghijklmnopqrst@example.com\nSubject: hi\nDate: Mon, 30 Nov 2026 07:00:00 +0000\nMessage-ID: <e1@attacker.example>\n\nhi\n"))
	signed := raw
	for i := 0; i < maxSignatures+3; i++ {
		signed = keys.sign(signed, "attacker.example", fmt.Sprintf("s%d", i))
	}
	for k := range keys.keys {
		delete(keys.keys, k) // no key is found: each lookup is wasted work
	}
	keys.lookups.Store(0)
	if _, err := verifyOwner(signed, "attacker.example", keys.lookup); err == nil {
		t.Fatal("verified")
	}
	if n := keys.lookups.Load(); n > maxAligned {
		t.Errorf("%d of %d signatures verified, want at most %d", n, maxSignatures+3, maxAligned)
	}
	keys.lookups.Store(0)
	_, _ = verifyOwner(signed, "victim.example", keys.lookup)
	if n := keys.lookups.Load(); n != 0 {
		t.Errorf("%d signatures of another domain verified", n)
	}
	// An owner reply that picked up signatures from forwarders on the way.
	owner := []byte(crlf("From: Owner <owner@gmail.example>\nTo: reply+abcdefghijklmnopqrst@example.com\nSubject: hi\nDate: Mon, 30 Nov 2026 07:00:00 +0000\nMessage-ID: <o2@gmail.example>\n\nhi\n"))
	owner = keys.sign(owner, "gmail.example", "s1")
	for i := 0; i < maxSignatures+1; i++ {
		owner = keys.sign(owner, fmt.Sprintf("fwd%d.example", i), "s1")
	}
	if _, err := verifyOwner(owner, "gmail.example", keys.lookup); err != nil {
		t.Errorf("owner reply with %d signatures: %v", maxSignatures+2, err)
	}
}

// Many refused signatures make a short reason, not one entry each.
func TestR4ManyRefusedSignaturesKeepTheReasonShort(t *testing.T) {
	keys := newDKIMKeys(t)
	one := headerBomb(keys, "attacker.example", 0, maxSignedFields)
	sig := one[:bytes.Index(one, []byte("From:"))]
	raw := append(bytes.Repeat(sig, 2000), one...)
	_, err := verifyOwner(raw, "attacker.example", keys.lookup)
	if err == nil || len(err.Error()) > 1024 {
		t.Fatalf("reason of %d bytes: %.200v", len(fmt.Sprint(err)), err)
	}
}
