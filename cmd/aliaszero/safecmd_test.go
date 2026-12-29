package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
	"github.com/AlveeeRahman/AliasZero/internal/server"
	"github.com/AlveeeRahman/AliasZero/internal/store"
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
		// A resend is signed with its own nonce (server.ResendHeader).
		want := server.SignResend([]byte(secret), r.Header.Get("X-AliasZero-Timestamp"), r.Header.Get(server.ResendHeader), r.Header.Get("X-AliasZero-From"), r.Header.Get("X-AliasZero-To"), body)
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
	queued2, err := k.Save(ctx, safecopy.Copy{Kind: safecopy.KindQueued, Stage: safecopy.StageBuilt, Reason: safecopy.ReasonGivenUp,
		EnvFrom: "support@example.com", Rcpt: "joe@customer.example", Raw: []byte(raw)}, "queued 8")
	if err != nil {
		t.Fatal(err)
	}
	// A later try of this one may have arrived: only its row says so.
	later, _ := k.Save(ctx, safecopy.Copy{Kind: safecopy.KindForward, Stage: safecopy.StageReceived, Reason: safecopy.ReasonWaiting,
		EnvFrom: "x@customer.example", Rcpt: "support@example.com", Raw: []byte(raw)}, "later")
	k.Save(ctx, safecopy.Copy{Kind: safecopy.KindForward, Stage: safecopy.StageReceived, Reason: safecopy.ReasonWaiting,
		EnvFrom: "x@customer.example", Rcpt: "support@example.com", Raw: []byte(raw), MaybeSent: true}, "later")
	// The owner's own reply from more than a week ago.
	k.Now = func() time.Time { return time.Now().Add(-8 * 24 * time.Hour) }
	oldReply, _ := k.Save(ctx, safecopy.Copy{Kind: safecopy.KindReply, Stage: safecopy.StageReceived, Reason: safecopy.ReasonRefused,
		EnvFrom: "owner@mail.example", Rcpt: "reply+abc@example.com", Raw: []byte(raw)}, "old reply")
	k.Now = nil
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
	if !strings.Contains(out, "bounces@customer.example") || !strings.Contains(out, "holds the mail in the clear") {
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
	if !strings.Contains(lout.String(), "local.resend hold the mail in the clear") {
		t.Fatalf("offline open says nothing of the clear files: %s", lout.String())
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
	// --force says which check it skipped.
	if out, err = safe("resend", "--force", "--recovery-key", recKey, maybe); err != nil || !strings.Contains(out, "--force skips this check: a send of this mail may have arrived") {
		t.Fatalf("forced maybe-sent: %v %s", err, out)
	}
	// The resend file from the owner's own computer needs no recovery key
	// here, and a changed one is refused.
	resendFile := filepath.Join(off, "local.resend")
	rb, err := os.ReadFile(resendFile)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(off, "bad.resend")
	os.WriteFile(bad, bytes.Replace(rb, []byte(`"rcpt": "support@example.com"`), []byte(`"rcpt": "other@example.com"`), 1), 0o600)
	if _, err := safe("resend", bad); err == nil || !strings.Contains(err.Error(), "does not hold") {
		t.Fatalf("a changed resend file: %v", err)
	}
	answer = "forwarded"
	if out, err = safe("resend", resendFile); err != nil || !strings.Contains(out, "removed") || !strings.Contains(out, "Delete it from this server now") {
		t.Fatalf("forwarded: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(cfg.SafeDir, "new", fwd+safecopy.Ext)); !os.IsNotExist(err) {
		t.Fatal("the file stayed after a resend that went out")
	}
	// A queued mail goes back in the delivery queue, once.
	qfile := filepath.Join(off, queued+safecopy.Ext)
	b, _ = os.ReadFile(filepath.Join(cfg.SafeDir, "new", queued+safecopy.Ext))
	os.WriteFile(qfile, b, 0o600)
	// An address that gets no more mail is not sent to again.
	sst, _, err := openStoreRing(cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	sst.Suppress(ctx, "jane@customer.example", store.SuppressBounced)
	sst.Close()
	if _, err := safe("resend", "--recovery-key", recKey, queued); err == nil || !strings.Contains(err.Error(), "no more mail") {
		t.Fatalf("resend to a stopped address: %v", err)
	}
	// --force sends it, and says which check it passed.
	if out, err = safe("resend", "--force", "--recovery-key", recKey, queued); err != nil || !strings.Contains(out, "delivery queue") || !strings.Contains(out, "--force skips this check: the address gets no more mail") {
		t.Fatalf("queued: %v %s", err, out)
	}
	sst, _, _ = openStoreRing(cfg, quiet)
	sst.Unsuppress(ctx, "jane@customer.example")
	sst.Close()
	// Without a check to skip, no --force is needed.
	if out, err = safe("resend", "--recovery-key", recKey, queued2); err != nil || !strings.Contains(out, "delivery queue") || strings.Contains(out, "--force") {
		t.Fatalf("queued without --force: %v %s", err, out)
	}
	if _, err := safe("resend", "--recovery-key", recKey, qfile); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("a queued copy sent again twice from its file: %v", err)
	}
	if _, err := safe("resend", "--recovery-key", recKey, later); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("a copy whose row says a later send may have arrived: %v", err)
	}
	if _, err := safe("resend", "--recovery-key", recKey, oldReply); err == nil || !strings.Contains(err.Error(), "mail app") {
		t.Fatalf("a reply older than a week: %v", err)
	}
	for _, id := range []string{later, oldReply} {
		if _, err := safe("drop", id); err != nil {
			t.Fatal(err)
		}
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
	gone := filepath.Join(cfg.SafeDir, "endpoint-gone")
	os.WriteFile(gone, []byte("x\n"), 0o600)
	if out, err := safe("repost"); err != nil || !strings.Contains(out, "on again") {
		t.Fatalf("repost: %v %s", err, out)
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatal("repost left the 410 mark")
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
	if n, _, err := st.QueueStats(ctx); err != nil || n != 2 {
		t.Fatalf("queue after resend: %d %v", n, err)
	}
}

// As root with a database that belongs to the service user, the command
// reads the recovery key and makes the output file before it switches to
// that user, so the key can stay where only root reads it. The switch is
// for good, so the test runs again in a child process.
func TestSafeOpenAsTheDatabaseOwner(t *testing.T) {
	needRoot(t)
	if os.Getenv("AZTEST_SAFE_CHILD") == "" {
		off, err := os.MkdirTemp("", "aztest-safe-off-") // root only
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(off)
		base, err := os.MkdirTemp("/tmp", "aztest-safe-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(base)
		os.Chmod(base, 0o755)
		cmd := exec.Command(os.Args[0], "-test.run=^TestSafeOpenAsTheDatabaseOwner$", "-test.count=1")
		cmd.Env = append(os.Environ(), "AZTEST_SAFE_CHILD="+off, "AZTEST_SAFE_BASE="+base)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		if b, err := os.ReadFile(filepath.Join(off, "out.eml")); err != nil || string(b) != "Subject: hi\r\n\r\nhello\r\n" {
			t.Fatalf("opened %q %v", b, err)
		}
		return
	}
	off := os.Getenv("AZTEST_SAFE_CHILD")
	withCreds(t)
	const nobody = 65534
	base := os.Getenv("AZTEST_SAFE_BASE")
	dir := filepath.Join(base, "lib")
	os.Mkdir(dir, 0o750)
	recKey := filepath.Join(off, "recovery.key")
	if err := key(t, io.Discard, "recovery-new", "--out", recKey); err != nil {
		t.Fatal(err)
	}
	makeDB(t, dir)
	env := writeEnv(t, off, "ALIASZERO_DB_PATH="+filepath.Join(dir, "aliaszero.db"), "ALIASZERO_RECOVERY_PUBLIC_KEY="+recKey+".pub", "ALIASZERO_SAFE_COPY=dir")
	if err := key(t, io.Discard, "migrate", "--env", env); err != nil {
		t.Fatal(err)
	}
	cfg := mustCfg(t, env)
	st, f, err := openStoreRing(cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := safeKeeper(cfg, st, f, quiet)
	id, err := k.Save(context.Background(), safecopy.Copy{Kind: safecopy.KindForward, Stage: safecopy.StageReceived, Reason: safecopy.ReasonRefused,
		EnvFrom: "a@customer.example", Rcpt: "support@example.com", Raw: []byte("Subject: hi\r\n\r\nhello\r\n")}, "k")
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	filepath.Walk(base, func(p string, _ os.FileInfo, _ error) error { return os.Chown(p, nobody, nobody) })
	if err := safeCmd([]string{"open", "--env", env, "--recovery-key", recKey, "--out", filepath.Join(off, "out.eml"), id}, io.Discard, quiet); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != nobody {
		t.Fatalf("the command did not switch to the database owner: euid %d", os.Geteuid())
	}
}
