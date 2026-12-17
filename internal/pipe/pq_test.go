package pipe

import (
	"bytes"
	"crypto/ed25519"
	"regexp"
	"testing"
)

// Part A since 2.1.0: the policy carries an ML-DSA-65 key bound to the Line
// key, and every sealing key is signed by both keys.
func TestPolicyIsSignedWithMLDSAToo(t *testing.T) {
	lk := lineKey(t)
	sk := sealKey(t, t0)
	b := NewPolicy("a.example", lk, []*SealPublic{sk.Public}, DefaultMaxAge).Marshal()
	p, err := ParsePolicy(b)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, b)
	}
	pq, _ := PQKey(lk)
	if p.PQKey == nil || !p.PQKey.Equal(pq.PublicKey()) {
		t.Fatal("pq-key missing or not the one derived from the Line key")
	}
	if !bytes.Equal(b, NewPolicy("a.example", lk, []*SealPublic{sk.Public}, DefaultMaxAge).Marshal()) {
		t.Fatal("the same keys made a different policy, so the TXT id would change for nothing")
	}

	// A wrong ML-DSA signature on the sealing key fails the whole policy,
	// even though the Ed25519 signature is still good.
	re := regexp.MustCompile(`(?m)^seal-key-pq: (\S+) (\S+)$`)
	m := re.FindSubmatch(b)
	if m == nil {
		t.Fatalf("no seal-key-pq line:\n%s", b)
	}
	other := NewPolicy("a.example", lineKey(t), []*SealPublic{sk.Public}, DefaultMaxAge).Marshal()
	mo := re.FindSubmatch(other)
	bad := bytes.Replace(b, m[2], mo[2], 1)
	if _, err := ParsePolicy(bad); err == nil {
		t.Fatal("a seal key with a wrong ML-DSA signature was accepted")
	}
	// Dropping the seal-key-pq line while keeping pq-key also fails.
	if _, err := ParsePolicy(re.ReplaceAll(b, nil)); err == nil {
		t.Fatal("a policy with pq-key but no seal-key-pq was accepted")
	}
	// A pq-key from another Line key does not bind to this one.
	rq := regexp.MustCompile(`(?m)^pq-key: .*$`)
	swapped := rq.ReplaceAll(b, rq.Find(other))
	if _, err := ParsePolicy(swapped); err == nil {
		t.Fatal("a pq-key from another Line key was accepted")
	}
}

// A 2.0 policy has no pq-key lines and still parses, so 2.0 peers keep
// working with Ed25519 alone.
func TestPolicyFrom20StillParses(t *testing.T) {
	b := NewPolicy("a.example", lineKey(t), []*SealPublic{sealKey(t, t0).Public}, DefaultMaxAge).Marshal()
	old := regexp.MustCompile(`(?m)^(pq-key|seal-key-pq): .*\n`).ReplaceAll(b, nil)
	p, err := ParsePolicy(old)
	if err != nil || p.PQKey != nil || len(p.Seal) != 1 {
		t.Fatalf("2.0 style policy: %v %+v", err, p)
	}
}

// Part B since 2.1.0: sealed mail carries both signatures, and a reader that
// knows the sender's pq-key checks the ML-DSA one.
func TestSealedMailIsSignedWithMLDSAToo(t *testing.T) {
	lk := lineKey(t)
	sk := sealKey(t, t0)
	raw, err := Seal(sk.Public, "sam@a.example", "you@b.example", []byte(innerMsg), lk, t0)
	if err != nil {
		t.Fatal(err)
	}
	in, err := Open([]*SealKey{sk}, "you@b.example", raw)
	if err != nil {
		t.Fatal(err)
	}
	pq, _ := PQKey(lk)
	if !in.VerifiedBy(lk.Public().(ed25519.PublicKey)) || !in.VerifiedByPQ(pq.PublicKey()) {
		t.Fatal("signatures do not check")
	}
	otherPQ, _ := PQKey(lineKey(t))
	if in.VerifiedByPQ(otherPQ.PublicKey()) {
		t.Fatal("ML-DSA signature checked with another domain's key")
	}
	in.pqsig = nil
	if in.VerifiedByPQ(pq.PublicKey()) {
		t.Fatal("mail with no ML-DSA signature counted as signed")
	}
}
