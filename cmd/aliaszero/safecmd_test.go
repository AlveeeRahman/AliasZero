package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
	"github.com/AlveeeRahman/AliasZero/internal/server"
)

// The commands an owner runs on safe copies: list, open with the offline
// key, send again through the running service, and delete.
func TestSafeCopyCommands(t *testing.T) {
	needRoot(t)
	withCreds(t)
	dir := t.TempDir()
	off := t.TempDir()
	recKey := filepath.Join(off, "recovery.key")
	if err := key(t, io.Discard, "recovery-new", "--out", recKey); err != nil {
		t.Fatal(err)
	}
	makeDB(t, dir)

	// A stand-in for the running service's inbound route.
	var mu sync.Mutex
	answer := "forwarded"
	var got [][]byte
	secret := strings.Repeat("a", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		want := server.Sign([]byte(secret), r.Header.Get("X-AliasZero-Timestamp"), r.Header.Get("X-AliasZero-From"), r.Header.Get("X-AliasZero-To"), body)
		if r.URL.Path != "/inbound" || r.Header.Get("X-AliasZero-Signature") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		got = append(got, body)
		a := answer
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]string{"status": a})
	}))
	defer srv.Close()
	env := writeEnv(t, dir, "ALIASZERO_RECOVERY_PUBLIC_KEY="+recKey+".pub", "ALIASZERO_SAFE_COPY=dir",
		"ALIASZERO_LISTEN="+srv.Listener.Addr().String())
	if err := key(t, io.Discard, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	cfg := mustCfg(t, env)
	st, f, err := openStoreRing(cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	k, err := safeKeeper(cfg, st, f, quiet)
	if err != nil || k == nil {
		t.Fatalf("keeper: %v %v", k, err)
	}
	ctx := context.Background()
	raw := "From: Jane <jane@customer.example>\r\nTo: support@example.com\r\nSubject: hello\r\nMessage-ID: <c9@customer.example>\r\n\r\nHi\r\n"
	fwd, err := k.Save(ctx, safecopy.Copy{Kind: safecopy.KindForward, Stage: safecopy.StageReceived, Reason: safecopy.ReasonRefused,
		EnvFrom: "bounces@customer.example", Rcpt: "support@example.com", Raw: []byte(raw)}, "support@example.com <c9@customer.example>")
	if err != nil {
		t.Fatal(err)
	}
	maybe, err := k.Save(ctx, safecopy.Copy{Kind: safecopy.KindForward, Stage: safecopy.StageReceived, Reason: safecopy.ReasonWaiting,
		EnvFrom: "bounces@customer.example", Rcpt: "support@example.com", Raw: []byte(raw), MaybeSent: true}, "other")
	if err != nil {
		t.Fatal(err)
	}
	queued, err := k.Save(ctx, safecopy.Copy{Kind: safecopy.KindQueued, Stage: safecopy.StageBuilt, Reason: safecopy.ReasonGivenUp,
		EnvFrom: "support@example.com", Rcpt: "jane@customer.example", Raw: []byte(raw)}, "queued 7")
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	safe := func(args ...string) (string, error) {
		var b bytes.Buffer
		err := safeCmd(append(args, "--env", env), &b, quiet)
		return b.String(), err
	}
	out, err := safe("list")
	if err != nil || !strings.Contains(out, fwd) || !strings.Contains(out, queued) || strings.Contains(out, "customer.example") {
		t.Fatalf("list: %v\n%s", err, out)
	}
	if _, err := safe("open", fwd); err == nil {
		t.Fatal("open without the recovery key")
	}
	eml := filepath.Join(off, "copy.eml")
	if out, err = safe("open", "--recovery-key", recKey, "--out", eml, fwd); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(eml); string(b) != raw {
		t.Fatalf("opened mail %q", b)
	}
	if !strings.Contains(out, "bounces@customer.example") {
		t.Fatalf("open: %s", out)
	}
	// On the owner's own computer: the copy file, the recovery key and the
	// server's public signing key, with no settings and no database.
	signer := filepath.Join(off, "signer.pub")
	if err := key(t, io.Discard, "show-signer", "--env", env, "--out", signer); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(off, fwd+safecopy.Ext)
	b, _ := os.ReadFile(filepath.Join(cfg.SafeDir, "new", fwd+safecopy.Ext))
	os.WriteFile(local, b, 0o600)
	var lout bytes.Buffer
	if err := safeCmd([]string{"open", "--recovery-key", recKey, local, "--out", filepath.Join(off, "local.eml")}, &lout, quiet); err == nil {
		t.Fatal("opened a copy file without checking its signature")
	}
	if err := safeCmd([]string{"open", "--recovery-key", recKey, "--signer", signer, local, "--out", filepath.Join(off, "local.eml")}, &lout, quiet); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(off, "local.eml")); string(b) != raw {
		t.Fatal("offline open")
	}
	// A mail whose last send may have arrived needs --force.
	if _, err := safe("resend", "--recovery-key", recKey, maybe); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("resend of a maybe-sent mail: %v", err)
	}
	// The relay drops it as already delivered: the copy stays.
	answer = "dropped"
	if out, err = safe("resend", "--recovery-key", recKey, fwd); err != nil || !strings.Contains(out, "stays") {
		t.Fatalf("dropped: %v %s", err, out)
	}
	if len(got) != 1 || string(got[0]) != raw {
		t.Fatalf("inbound got %d", len(got))
	}
	// Sent: the copy is removed.
	answer = "forwarded"
	if out, err = safe("resend", "--recovery-key", recKey, fwd); err != nil || !strings.Contains(out, "removed") {
		t.Fatalf("forwarded: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(cfg.SafeDir, "new", fwd+safecopy.Ext)); !os.IsNotExist(err) {
		t.Fatal("the file stayed after a resend that went out")
	}
	// A queued mail goes back in the delivery queue, once.
	qfile := filepath.Join(off, queued+safecopy.Ext)
	b, _ = os.ReadFile(filepath.Join(cfg.SafeDir, "new", queued+safecopy.Ext))
	os.WriteFile(qfile, b, 0o600)
	if out, err = safe("resend", "--recovery-key", recKey, queued); err != nil || !strings.Contains(out, "delivery queue") {
		t.Fatalf("queued: %v %s", err, out)
	}
	if _, err := safe("resend", "--recovery-key", recKey, qfile); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("a queued copy sent again twice from its file: %v", err)
	}
	if out, err = safe("drop", maybe); err != nil {
		t.Fatal(err)
	}
	if out, _ = safe("list"); !strings.Contains(out, "no safe copies") {
		t.Fatalf("after drop: %s", out)
	}
	if _, err := safe("drop", maybe); err == nil {
		t.Fatal("dropped a copy twice")
	}
	if out, err := safe("secret"); err != nil || !strings.HasPrefix(out, "whsec_") {
		t.Fatalf("secret: %v %s", err, out)
	} else if _, err := safecopy.ParseSecret(strings.Fields(out)[0]); err != nil {
		t.Fatal(err)
	}
	st, _, err = openStoreRing(cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n, _, err := st.QueueStats(ctx); err != nil || n != 1 {
		t.Fatalf("queue after resend: %d %v", n, err)
	}
}
