package directsend

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/authctx"
	"github.com/emersion/go-msgauth/dkim"
)

// The checks below verify an ARC set with code written apart from arc.go
// (RFC 8617 sections 5.1 and 5.2, RFC 6376 section 3.4), so a mistake in the
// sealer's canonical forms is not repeated by the check.

const edgeResults = "mx.cloudflare.net; dkim=pass header.d=example.org header.s=sel header.b=AbCdEfGh; spf=pass smtp.mailfrom=example.org; dmarc=pass header.from=example.org; arc=none"

func forward(results string) []byte {
	head := "From: \"Ann (via support)\" <support@example.net>\r\n" +
		"Reply-To: <reply+abc@example.net>\r\n" +
		"To: <owner@example.com>\r\n" +
		"Subject: Order 12\r\n" +
		"Date: Thu, 17 Dec 2026 23:00:00 +0000\r\n" +
		"Message-ID: <fwd.1@example.net>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n"
	if results != "" {
		head += authctx.Header + ": " + results + "\r\n"
	}
	return []byte(head + "\r\nHello,  where is\t my order?  \r\n\r\n\r\n")
}

// longForward is a forward with enough signed fields that the AMS h= list
// runs past one line, as a reply in a thread does.
func longForward() []byte {
	return []byte("Cc: <team@example.com>\r\n" +
		"In-Reply-To: <orig.1@example.org>\r\n" +
		"References: <orig.0@example.org> <orig.1@example.org>\r\n" +
		"Content-Transfer-Encoding: 7bit\r\n" +
		"List-Id: <support.example.net>\r\n" + string(forward(edgeResults)))
}

type tfield struct{ name, raw string }

func tfields(msg string) ([]tfield, string) {
	head, body, _ := strings.Cut(msg, "\r\n\r\n")
	var out []tfield
	for _, l := range strings.Split(head, "\r\n") {
		if l != "" && (l[0] == ' ' || l[0] == '\t') {
			out[len(out)-1].raw += "\r\n" + l
			continue
		}
		n, _, _ := strings.Cut(l, ":")
		out = append(out, tfield{strings.ToLower(n), l})
	}
	return out, body
}

var wsp = regexp.MustCompile(`[ \t]+`)

func tcanonHeader(raw string) string {
	n, v, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", ""), ":")
	return strings.ToLower(strings.TrimSpace(n)) + ":" + strings.TrimSpace(wsp.ReplaceAllString(v, " ")) + "\r\n"
}

func tcanonBody(body string) string {
	lines := strings.Split(body, "\r\n")
	for i := range lines {
		lines[i] = strings.TrimRight(wsp.ReplaceAllString(lines[i], " "), " ")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func ttags(raw string) map[string]string {
	_, v, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", ""), ":")
	out := map[string]string{}
	for _, p := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(p, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
	}
	return out
}

// emptyB is the field with its b= value removed, everything else as written.
func emptyB(raw string) string {
	return regexp.MustCompile(`(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*`).ReplaceAllString(raw, "$1$2")
}

func tverify(pub crypto.PublicKey, data, b64 string) error {
	sig, err := base64.StdEncoding.DecodeString(wsp.ReplaceAllString(strings.ReplaceAll(b64, "\r\n", ""), ""))
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(data))
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig)
	case ed25519.PublicKey:
		if !ed25519.Verify(k, h[:], sig) {
			return fmt.Errorf("ed25519 signature does not verify")
		}
		return nil
	}
	return fmt.Errorf("unknown key")
}

// verifyARC checks the one ARC set in msg and returns its AAR payload.
func verifyARC(t *testing.T, msg string, pub crypto.PublicKey) (string, error) {
	t.Helper()
	fields, body := tfields(msg)
	var as, ams, aar *tfield
	for i := range fields {
		switch fields[i].name {
		case "arc-seal":
			if as != nil {
				return "", fmt.Errorf("two ARC-Seal fields")
			}
			as = &fields[i]
		case "arc-message-signature":
			ams = &fields[i]
		case "arc-authentication-results":
			aar = &fields[i]
		}
	}
	if as == nil || ams == nil || aar == nil {
		return "", fmt.Errorf("ARC set is not complete")
	}
	st, mt := ttags(as.raw), ttags(ams.raw)
	if st["i"] != "1" || mt["i"] != "1" || st["cv"] != "none" {
		return "", fmt.Errorf("want i=1 and cv=none, got seal %v", st)
	}
	if _, ok := st["h"]; ok {
		return "", fmt.Errorf("ARC-Seal must not carry h=")
	}
	if mt["c"] != "relaxed/relaxed" {
		return "", fmt.Errorf("c=%s", mt["c"])
	}
	bh := sha256.Sum256([]byte(tcanonBody(body)))
	if base64.StdEncoding.EncodeToString(bh[:]) != mt["bh"] {
		return "", fmt.Errorf("body hash differs")
	}
	used := map[string]int{}
	var data strings.Builder
	for _, k := range strings.Split(mt["h"], ":") {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "arc-seal" || k == "arc-message-signature" || k == "arc-authentication-results" || k == "authentication-results" {
			return "", fmt.Errorf("AMS signs %s", k)
		}
		seen := 0
		for i := len(fields) - 1; i >= 0; i-- {
			if fields[i].name == k {
				if seen == used[k] {
					data.WriteString(tcanonHeader(fields[i].raw))
					break
				}
				seen++
			}
		}
		used[k]++
	}
	data.WriteString(strings.TrimSuffix(tcanonHeader(emptyB(ams.raw)), "\r\n"))
	if err := tverify(pub, data.String(), mt["b"]); err != nil {
		return "", fmt.Errorf("AMS: %w", err)
	}
	seal := tcanonHeader(aar.raw) + tcanonHeader(ams.raw) + strings.TrimSuffix(tcanonHeader(emptyB(as.raw)), "\r\n")
	if err := tverify(pub, seal, st["b"]); err != nil {
		return "", fmt.Errorf("seal: %w", err)
	}
	_, v, _ := strings.Cut(tcanonHeader(aar.raw), ":")
	return strings.TrimSuffix(v, "\r\n"), nil
}

func arcKeys(t *testing.T) map[string]crypto.Signer {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ek, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]crypto.Signer{"rsa": rk, "ed25519": ek}
}

func TestForwardIsSealedWithTheEdgeResult(t *testing.T) {
	key := arcKeys(t)["rsa"]
	s := &Sender{HelloName: "mail.example.net", DKIM: &DKIM{Selector: "az", Key: key}}
	out, err := s.prepare("bounce@example.net", forward(edgeResults))
	if err != nil {
		t.Fatal(err)
	}
	msg := string(out)
	if strings.Contains(strings.ToLower(msg), strings.ToLower(authctx.Header)) {
		t.Fatal("the private field left the server")
	}
	if !strings.HasPrefix(msg, "ARC-Seal: i=1;") {
		t.Fatalf("the ARC set is not on top:\n%s", msg[:200])
	}
	aar, err := verifyARC(t, msg, key.Public())
	if err != nil {
		t.Fatalf("%v\n%s", err, msg)
	}
	if aar != "i=1; "+edgeResults {
		t.Fatalf("AAR = %q", aar)
	}
	mt := ttags(fieldOf(msg, "arc-message-signature"))
	if mt["d"] != "example.net" || mt["s"] != "az" || !strings.HasPrefix(strings.ToLower(mt["h"]), "dkim-signature:") {
		t.Fatalf("AMS tags %v", mt)
	}
	for _, l := range strings.Split(msg[:strings.Index(msg, "\r\n\r\n")], "\r\n") {
		if len(l) > 998 {
			t.Fatalf("header line of %d characters", len(l))
		}
	}
}

func TestAnEd25519KeySignsButDoesNotSeal(t *testing.T) {
	s := &Sender{DKIM: &DKIM{Selector: "az", Key: arcKeys(t)["ed25519"]}}
	out, err := s.prepare("bounce@example.net", forward(edgeResults))
	if err != nil {
		t.Fatal(err)
	}
	msg := strings.ToLower(string(out))
	if strings.Contains(msg, "arc-seal") || strings.Contains(msg, strings.ToLower(authctx.Header)) || !strings.Contains(msg, "dkim-signature:") {
		t.Fatalf("want DKIM only, no ARC set and no private field:\n%s", out)
	}
}

func fieldOf(msg, name string) string {
	fields, _ := tfields(msg)
	for _, f := range fields {
		if f.name == name {
			return f.raw
		}
	}
	return ""
}

func TestAChangedForwardFailsTheCheck(t *testing.T) {
	key := arcKeys(t)["rsa"]
	s := &Sender{DKIM: &DKIM{Selector: "az", Key: key}}
	out, err := s.prepare("bounce@example.net", forward(edgeResults))
	if err != nil {
		t.Fatal(err)
	}
	msg := string(out)
	for what, changed := range map[string]string{
		"subject": strings.Replace(msg, "Subject: Order 12", "Subject: Order 13", 1),
		"body":    strings.Replace(msg, "my order", "my money", 1),
		"result":  strings.Replace(msg, "dmarc=pass header.from", "dmarc=fail header.from", 1),
	} {
		if changed == msg {
			t.Fatalf("%s: nothing changed", what)
		}
		if _, err := verifyARC(t, changed, key.Public()); err == nil {
			t.Errorf("a changed %s still verifies", what)
		}
	}
}

func TestNoResultMeansNoARCSet(t *testing.T) {
	key := arcKeys(t)["rsa"]
	s := &Sender{DKIM: &DKIM{Selector: "az", Key: key}}
	out, err := s.prepare("bounce@example.net", forward(""))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "ARC-") {
		t.Fatal("ARC set added without a result")
	}
	if !strings.Contains(string(out), "DKIM-Signature:") {
		t.Fatal("not DKIM-signed")
	}
	plain := &Sender{}
	out, err = plain.prepare("bounce@example.net", forward(edgeResults))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(out)), strings.ToLower(authctx.Header)) {
		t.Fatal("the private field left the server without DKIM")
	}
}

// TestARCSealPassesAnOutsideVerifier hands a sealed forward to dkimpy's
// arc_verify. scripts/ci.sh sets ALIASZERO_TEST_ARC_PYTHON to a Python with
// the pinned dkimpy; without it the test is skipped.
func TestARCSealPassesAnOutsideVerifier(t *testing.T) {
	py := os.Getenv("ALIASZERO_TEST_ARC_PYTHON")
	if py == "" {
		t.Skip("ALIASZERO_TEST_ARC_PYTHON is not set")
	}
	script, err := filepath.Abs("../../scripts/arc_check/verify.py")
	if err != nil {
		t.Fatal(err)
	}
	key := arcKeys(t)["rsa"]
	s := &Sender{HelloName: "mail.example.net", DKIM: &DKIM{Selector: "az", Key: key}}
	out, err := s.prepare("bounce@example.net", longForward())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := Record(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	msgPath, recPath := filepath.Join(dir, "m.eml"), filepath.Join(dir, "rec.txt")
	if err := os.WriteFile(msgPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(py, "-I", script, msgPath, "az", "example.net", recPath).CombinedOutput()
	t.Logf("%s", res)
	if err != nil {
		t.Fatalf("dkimpy did not pass the chain: %v", err)
	}
}

// A reply that signs many headers has an h= list longer than one line. The
// DKIM-Signature is folded at the spaces after the colons in h= (RFC 6376
// section 3.5 allows them as FWS) and inside b= and bh=, so no line passes 78
// characters (RFC 5322 section 2.1.1), and the folded field still verifies
// for RSA (RFC 6376 section 3.3.1) and Ed25519 (RFC 8463).
func TestTheDKIMSignatureIsFolded(t *testing.T) {
	for name, key := range arcKeys(t) {
		s := &Sender{DKIM: &DKIM{Selector: "az", Key: key}}
		out, err := s.prepare("bounce@example.net", longForward())
		if err != nil {
			t.Fatal(err)
		}
		f := fieldOf(string(out), "dkim-signature")
		tags := ttags(f)
		if len(tags["h"]) < 120 {
			t.Fatalf("%s: the test needs an h= list longer than one line, got %d characters", name, len(tags["h"]))
		}
		if want := map[string]string{"rsa": "rsa-sha256", "ed25519": "ed25519-sha256"}[name]; tags["a"] != want {
			t.Fatalf("%s: a=%s, want %s", name, tags["a"], want)
		}
		lines := strings.Split(f, "\r\n")
		if len(lines) < 3 {
			t.Fatalf("%s: the signature was not folded: %q", name, f)
		}
		for _, l := range lines {
			if len(l) > 78 {
				t.Fatalf("%s: a %d character line: %.60s", name, len(l), l)
			}
		}
		rec, _ := Record(key)
		verifs, err := dkim.VerifyWithOptions(bytes.NewReader(out), &dkim.VerifyOptions{
			LookupTXT: func(n string) ([]string, error) {
				if n == "az._domainkey.example.net" {
					return []string{rec}, nil
				}
				return nil, notFound(n)
			},
		})
		if err != nil || len(verifs) != 1 || verifs[0].Err != nil {
			t.Fatalf("%s: folded signature does not verify: %v %+v", name, err, verifs)
		}
	}
}

// During a DKIM key rotation every mail carries a signature from each key
// (RFC 6376 section 4.2), so it passes under the old selector and the new
// one. A verifier that sees either record gets a pass, and the ARC set is
// still made with the current key.
func TestARotationSignsWithBothKeys(t *testing.T) {
	keys := arcKeys(t)
	s := &Sender{DKIM: &DKIM{Selector: "az", Key: keys["rsa"], Next: &DKIM{Selector: "az2", Key: keys["ed25519"]}}}
	out, err := s.prepare("bounce@example.net", forward(edgeResults))
	if err != nil {
		t.Fatal(err)
	}
	recOld, _ := Record(keys["rsa"])
	recNew, _ := Record(keys["ed25519"])
	for _, published := range []map[string]string{
		{"az._domainkey.example.net": recOld, "az2._domainkey.example.net": recNew},
		{"az._domainkey.example.net": recOld},
		{"az2._domainkey.example.net": recNew},
	} {
		verifs, err := dkim.VerifyWithOptions(bytes.NewReader(out), &dkim.VerifyOptions{
			LookupTXT: func(name string) ([]string, error) {
				if r, ok := published[name]; ok {
					return []string{r}, nil
				}
				return nil, notFound(name)
			},
		})
		if err != nil || len(verifs) != 2 {
			t.Fatalf("want two signatures: %v %+v", err, verifs)
		}
		pass := 0
		for _, v := range verifs {
			if v.Err == nil && v.Domain == "example.net" {
				pass++
			}
		}
		if pass != len(published) {
			t.Fatalf("with %v published, %d of 2 signatures pass, want %d", published, pass, len(published))
		}
	}
	if _, err := verifyARC(t, string(out), keys["rsa"].Public()); err != nil {
		t.Fatalf("the current RSA key should still seal a valid ARC set: %v", err)
	}
}

// Every line the seal writes stays within 78 characters (RFC 5322 section
// 2.2.3), the long b= values included.
func TestTheARCSetIsFolded(t *testing.T) {
	key := arcKeys(t)["rsa"]
	s := &Sender{HelloName: "mail.example.net", DKIM: &DKIM{Selector: "az", Key: key}}
	out, err := s.prepare("bounce@example.net", longForward())
	if err != nil {
		t.Fatal(err)
	}
	if h := ttags(fieldOf(string(out), "arc-message-signature"))["h"]; len(h) < 120 {
		t.Fatalf("the test needs an h= list longer than one line, got %d characters", len(h))
	}
	if _, err := verifyARC(t, string(out), key.Public()); err != nil {
		t.Fatalf("folded set does not verify: %v", err)
	}
	for _, name := range []string{"ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results"} {
		f := fieldOf(string(out), strings.ToLower(name))
		if f == "" {
			t.Fatalf("no %s field", name)
		}
		for _, l := range strings.Split(f, "\r\n") {
			if len(l) > 78 {
				t.Fatalf("%s has a %d character line: %.60s", name, len(l), l)
			}
		}
	}
}

// Fields a replayer could add to mislead the reader are signed once more
// than they appear, so adding one later breaks the signature.
func TestOversignedFieldsAreListedOnceMore(t *testing.T) {
	d := &DKIM{Selector: "az", Key: arcKeys(t)["ed25519"]}
	out, err := d.sign("relay.example", []byte("From: a@relay.example\r\nTo: b@mail.example\r\nSubject: hi\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	h := strings.ToLower(strings.Join(strings.Fields(ttags(fieldOf(string(out), "dkim-signature"))["h"]), ""))
	count := map[string]int{}
	for _, n := range strings.Split(h, ":") {
		count[n]++
	}
	for f, want := range map[string]int{"from": 2, "to": 2, "subject": 2, "reply-to": 1, "cc": 1, "date": 0} {
		if count[f] != want {
			t.Fatalf("h= lists %s %d times, want %d: %q", f, count[f], want, h)
		}
	}
}
