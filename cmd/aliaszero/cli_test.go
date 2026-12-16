package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/keystore"
	"github.com/AlveeeRahman/AliasZero/internal/seal"
	"github.com/AlveeeRahman/AliasZero/internal/smtpout"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// writeEnv writes a settings file whose database sits in dir.
func writeEnv(t *testing.T, dir string, extra ...string) string {
	t.Helper()
	lines := append([]string{
		"ALIASZERO_SECRET=" + strings.Repeat("a", 64),
		"ALIASZERO_DOMAIN=example.com",
		`ALIASZERO_ALIASES="Example Support <support@example.com>"`,
		"ALIASZERO_OWNERS=owner@mail.example",
		"ALIASZERO_SMTP_HOST=smtp.example.net",
		"ALIASZERO_DB_PATH=" + filepath.Join(dir, "aliaszero.db"),
	}, extra...)
	p := filepath.Join(dir, "env")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

// makeDB makes the database and key the way the service does on first start.
func makeDB(t *testing.T, dir string, threads ...store.Thread) {
	t.Helper()
	key, _, err := seal.LoadOrCreateKeyFile(filepath.Join(dir, "aliaszero.key"))
	if err != nil {
		t.Fatal(err)
	}
	sl, _ := seal.New(key)
	st, err := store.Open(filepath.Join(dir, "aliaszero.db"), sl)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, th := range threads {
		if err := st.CreateThread(context.Background(), th); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInitPrintsASettingsFileTheServerAccepts(t *testing.T) {
	var out bytes.Buffer
	err := initEnv([]string{"--domain", "example.com", "--alias", "Example Support <support@example.com>", "--owners", "me@mail.example"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "env")
	os.WriteFile(p, out.Bytes(), 0o640)
	file, err := config.ReadEnvFile(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(func(k string) string { return file[k] })
	if err != nil {
		t.Fatalf("the printed file does not load: %v", err)
	}
	if len(cfg.Secret) != 64 || cfg.Aliases[0].Name != "Example Support" || cfg.DBPath != "/var/lib/aliaszero/aliaszero.db" {
		t.Fatalf("unexpected settings: secret %d chars, alias %v, db %s", len(cfg.Secret), cfg.Aliases, cfg.DBPath)
	}
	var again bytes.Buffer
	initEnv([]string{"--domain", "example.com", "--alias", "S <support@example.com>", "--owners", "me@mail.example"}, &again)
	if bytes.Contains(again.Bytes(), []byte(cfg.Secret)) {
		t.Fatal("two runs printed the same secret")
	}
}

func TestInitRefusesALineBreakInAnAnswer(t *testing.T) {
	err := initEnv([]string{"--domain", "example.com", "--alias", "S <support@example.com>\nALIASZERO_REQUIRE_DKIM=false", "--owners", "me@mail.example"}, io.Discard)
	if err == nil {
		t.Fatal("a line break could add a setting of its own")
	}
}

func TestTheCommandsNeverMakeANewDatabase(t *testing.T) {
	dir := t.TempDir()
	env := writeEnv(t, dir)
	err := manage("threads", []string{"--env", env}, io.Discard, quiet)
	if !errors.Is(err, errNoDatabase) {
		t.Fatalf("want a no-database error, got %v", err)
	}
	for _, f := range []string{"aliaszero.db", "aliaszero.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Fatalf("%s was made", f)
		}
	}
}

func TestARelativeDatabasePathGetsAClearHint(t *testing.T) {
	dir := t.TempDir()
	env := writeEnv(t, dir, "ALIASZERO_DB_PATH=aliaszero.db")
	err := manage("threads", []string{"--env", env}, io.Discard, quiet)
	if err == nil || !strings.Contains(err.Error(), "ALIASZERO_DB_PATH=/var/lib/aliaszero/aliaszero.db") {
		t.Fatalf("want a hint to set an absolute path, got %v", err)
	}
}

func TestAMissingKeyIsNotReplacedWithANewOne(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	os.Remove(filepath.Join(dir, "aliaszero.key"))
	err := manage("threads", []string{"--env", writeEnv(t, dir)}, io.Discard, quiet)
	if err == nil || !strings.Contains(err.Error(), "Restore it from your backup") {
		t.Fatalf("want a restore message, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "aliaszero.key")); err == nil {
		t.Fatal("a new key was made, which could never open the old database")
	}
}

func TestThreadsRevokeAndReopen(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir,
		store.Thread{Token: "tok-one", Alias: "Example Support <support@example.com>", CustomerName: "Jane", CustomerAddr: "jane@customer.example"},
		store.Thread{Token: "tok-two", Alias: "Example Support <support@example.com>", CustomerName: "Jane", CustomerAddr: "jane@customer.example"},
	)
	env := writeEnv(t, dir)

	var out bytes.Buffer
	if err := manage("threads", []string{"--env", env}, &out, quiet); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "jane@customer.example") || !strings.Contains(out.String(), "j***@customer.example") {
		t.Fatalf("the customer address should be masked:\n%s", out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want a header and two rows:\n%s", out.String())
	}
	id := strings.Fields(lines[1])[0]

	out.Reset()
	if err := manage("revoke", []string{"--env", env, id}, &out, quiet); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "closed "+id) {
		t.Fatalf("revoke said: %s", out.String())
	}
	out.Reset()
	manage("threads", []string{"--env", env}, &out, quiet)
	if !strings.Contains(out.String(), id+"  revoked") {
		t.Fatalf("the conversation should show as revoked:\n%s", out.String())
	}
	if err := manage("reopen", []string{"--env", env, id}, io.Discard, quiet); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if err := manage("revoke-customer", []string{"--env", env, "Jane@Customer.example"}, &out, quiet); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "closed 2 open conversation(s)") {
		t.Fatalf("revoke-customer said: %s", out.String())
	}

	if err := manage("revoke", []string{"--env", env, "ffffff"}, io.Discard, quiet); err == nil || !strings.Contains(err.Error(), "aliaszero threads") {
		t.Fatalf("an unknown id should point to aliaszero threads, got %v", err)
	}
	if err := manage("revoke", []string{"--env", env}, io.Discard, quiet); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("a missing id should print usage, got %v", err)
	}
}

type fakeDNS struct {
	mx  []string
	txt map[string][]string
	err error
}

func (f fakeDNS) MX(context.Context, string) ([]string, error) { return f.mx, f.err }
func (f fakeDNS) TXT(_ context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.txt[name], nil
}

func TestDoctorOnlyWarnsWhenDNSCannotBeReached(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	var out bytes.Buffer
	if doctor([]string{"--env", writeEnv(t, dir)}, &out, quiet, fakeDNS{err: errors.New("no network")}) {
		t.Fatalf("DNS trouble should not fail the doctor:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "WARN could not look up MX") || !strings.Contains(out.String(), "ok   database opens") {
		t.Fatalf("unexpected doctor output:\n%s", out.String())
	}
}

func TestDoctorPassesAFinishedSetup(t *testing.T) {
	withCreds(t)
	dir := t.TempDir()
	makeDB(t, dir, jane)
	recKey := filepath.Join(t.TempDir(), "recovery.key")
	if err := keyCmd([]string{"recovery-new", "--out", recKey}, io.Discard, quiet); err != nil {
		t.Fatal(err)
	}
	fakeResend(t, "enforced", 0, nil)
	env := writeEnv(t, dir, "ALIASZERO_RECOVERY_PUBLIC_KEY="+recKey+".pub", "ALIASZERO_SMTP_HOST=smtp.resend.com", "ALIASZERO_SMTP_PASSWORD=re_test")
	for _, args := range [][]string{{"migrate"}, {"rotate"}, {"migrate", "--remove-old"}} {
		if err := keyCmd(append(args, "--env", env), io.Discard, quiet); err != nil {
			t.Fatal(args, err)
		}
	}
	if err := backupNow([]string{"--env", env}, io.Discard, quiet); err != nil {
		t.Fatal(err)
	}
	cfg := mustCfg(t, env)
	f, _ := keystore.Locate(keyOptions(cfg))
	if err := keepSafe(context.Background(), withNoBackups(cfg), nil, f, quiet); err != nil {
		t.Fatal(err)
	}
	dns := fakeDNS{
		mx: []string{"route1.mx.cloudflare.net."},
		txt: map[string][]string{
			"_dmarc.example.com":            {"v=DMARC1; p=reject; rua=mailto:d@example.com"},
			"_mta-sts.example.com":          {"v=STSv1; id=1"},
			"_smtp._tls.example.com":        {"v=TLSRPTv1; rua=mailto:t@example.com"},
			"resend._domainkey.example.com": {"v=DKIM1; p=MIGfMA0G"},
			"send.example.com":              {"v=spf1 include:amazonses.com ~all"},
			"example.com":                   {"v=spf1 -all"},
		},
	}
	var out bytes.Buffer
	if doctor([]string{"--env", env}, &out, quiet, dns) || strings.Contains(out.String(), "\nWARN ") {
		t.Fatalf("a finished setup should be all ok:\n%s", out.String())
	}
	for _, want := range []string{"encrypted system credential", "signed with ML-DSA-87", "sealed to ML-KEM-1024+P-384", "newest backup is"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("doctor does not say %q:\n%s", want, out.String())
		}
	}
}

// A 1.x install keeps working, and the doctor says what to do next.
func TestDoctorWarnsAboutA1xKey(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	var out bytes.Buffer
	if doctor([]string{"--env", writeEnv(t, dir)}, &out, quiet, fakeDNS{err: errors.New("offline")}) {
		t.Fatalf("a 1.x key should not fail the doctor:\n%s", out.String())
	}
	for _, want := range []string{"WARN the database key is still in the 1.x place", "sudo aliaszero key migrate", "ALIASZERO_RECOVERY_PUBLIC_KEY is not set"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("doctor does not say %q:\n%s", want, out.String())
		}
	}
}

func TestDoctorFailsOnAWorldReadableSettingsFile(t *testing.T) {
	dir := t.TempDir()
	env := writeEnv(t, dir)
	os.Chmod(env, 0o644)
	var out bytes.Buffer
	if !doctor([]string{"--env", env}, &out, quiet, fakeDNS{err: errors.New("no network")}) {
		t.Fatalf("a world-readable secret should fail:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "chmod 640") {
		t.Fatalf("the fix should be named:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "no database at") {
		t.Fatalf("a missing database on a new install is not a failure:\n%s", out.String())
	}
}

func TestDoctorFailsOnBadSettings(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "env")
	os.WriteFile(p, []byte("ALIASZERO_DOMAIN=example.com\n"), 0o640)
	var out bytes.Buffer
	if !doctor([]string{"--env", p}, &out, quiet, fakeDNS{}) || !strings.Contains(out.String(), "FAIL settings") {
		t.Fatalf("missing settings should fail:\n%s", out.String())
	}
}

func TestPGPIsOffByDefaultAndNeedsSomethingToDo(t *testing.T) {
	dir := t.TempDir()
	file, _ := config.ReadEnvFile(writeEnv(t, dir))
	cfg, err := config.Load(func(k string) string { return file[k] })
	if err != nil || cfg.PGP {
		t.Fatalf("PGP should be off by default: %v %v", cfg.PGP, err)
	}
	if enc, _, err := pgpPolicy(context.Background(), cfg, nil); enc != nil || err != nil {
		t.Fatalf("no policy when off, got %v %v", enc, err)
	}
	file, _ = config.ReadEnvFile(writeEnv(t, dir, "ALIASZERO_PGP=on"))
	if _, err := config.Load(func(k string) string { return file[k] }); err == nil || !strings.Contains(err.Error(), "ALIASZERO_PGP_OWNER_KEY") {
		t.Fatalf("PGP on with nothing to do should say what is missing, got %v", err)
	}
	// The off switch wins over the other two settings.
	file, _ = config.ReadEnvFile(writeEnv(t, dir, "ALIASZERO_PGP=off", "ALIASZERO_PGP_WKD=on", "ALIASZERO_PGP_OWNER_KEY=/nope.asc"))
	cfg, err = config.Load(func(k string) string { return file[k] })
	if err != nil {
		t.Fatal(err)
	}
	if enc, _, _ := pgpPolicy(context.Background(), cfg, nil); enc != nil {
		t.Fatal("ALIASZERO_PGP=off must turn everything off")
	}
}

func TestABadOwnerKeyStopsTheStartAndFailsTheDoctor(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	keyFile := filepath.Join(dir, "owner.asc")
	os.WriteFile(keyFile, []byte("not a key"), 0o644)
	env := writeEnv(t, dir, "ALIASZERO_PGP=on", "ALIASZERO_PGP_OWNER_KEY="+keyFile)
	file, _ := config.ReadEnvFile(env)
	cfg, err := config.Load(func(k string) string { return file[k] })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pgpPolicy(context.Background(), cfg, nil); err == nil {
		t.Fatal("an unusable owner key should stop the start")
	}
	var out bytes.Buffer
	if !doctor([]string{"--env", env}, &out, quiet, fakeDNS{err: errors.New("no network")}) || !strings.Contains(out.String(), "FAIL owner PGP key") {
		t.Fatalf("the doctor should fail on the key:\n%s", out.String())
	}
}

func TestRelayKeyCommandAndDoctor(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir, "ALIASZERO_PGP=on", "ALIASZERO_PGP_RELAY_KEY=on")
	var out bytes.Buffer
	if err := relayKey([]string{"--env", env}, &out, quiet); err == nil || !strings.Contains(err.Error(), "no relay key yet") {
		t.Fatalf("before the first start: %v", err)
	}
	file, _ := config.ReadEnvFile(env)
	cfg, err := config.Load(func(k string) string { return file[k] })
	if err != nil {
		t.Fatal(err)
	}
	st, err := openStore(cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if _, rk, err := pgpPolicy(context.Background(), cfg, st); err != nil || rk == nil {
		t.Fatalf("relay key not made: %v", err)
	}
	st.Close()

	for _, addr := range []string{"", "support@example.com", "reply+abcdefghijklmnopqrst@example.com"} {
		out.Reset()
		args := []string{"--env", env}
		if addr != "" {
			args = append(args, addr)
		}
		if err := relayKey(args, &out, quiet); err != nil || !strings.Contains(out.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
			t.Fatalf("%q: %v\n%s", addr, err, out.String())
		}
	}
	for _, addr := range []string{"owner@mail.example", "reply+short@example.com", "reply+abcdefghijklmnopqrst@other.example"} {
		if err := relayKey([]string{"--env", env, addr}, &out, quiet); err == nil {
			t.Fatalf("%s should be refused", addr)
		}
	}
	out.Reset()
	doctor([]string{"--env", env}, &out, quiet, fakeDNS{err: errors.New("no network")})
	if !strings.Contains(out.String(), "ok   relay key ") || !strings.Contains(out.String(), "reaches you decrypted") {
		t.Fatalf("doctor:\n%s", out.String())
	}
}

// init takes as many support addresses as the owner needs, and gives some of
// them a mailbox of their own.
func TestInitTakesManyAddressesAndTheirInboxes(t *testing.T) {
	var out bytes.Buffer
	err := initEnv([]string{"--domain", "example.com",
		"--alias", "Example Support <support@example.com>",
		"--alias", "Founder <founder@example.com>",
		"--alias", "Sales <sales@example.com>",
		"--owners", "me@mail.example",
		"--inbox", "founder@example.com=boss@work.example",
		"--inbox", "sales@example.com=sales1@team.example,sales2@team.example"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "env")
	os.WriteFile(p, out.Bytes(), 0o640)
	file, err := config.ReadEnvFile(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(func(k string) string { return file[k] })
	if err != nil {
		t.Fatalf("the printed file does not load: %v", err)
	}
	if len(cfg.Aliases) != 3 || cfg.Aliases[2].Address != "sales@example.com" || len(cfg.Inboxes) != 2 ||
		cfg.Inboxes[1].Owners[1] != "sales2@team.example" || cfg.ForwardTo != "me@mail.example" {
		t.Fatalf("aliases %v, inboxes %+v, forward %s", cfg.Aliases, cfg.Inboxes, cfg.ForwardTo)
	}
	for _, bad := range [][]string{
		{"--inbox", "nobody@example.com=x@y.example"},       // not a support address
		{"--inbox", "founder@example.com=me@mail.example"},  // already in --owners
		{"--alias", "Ops <ops@example.com>; ALIASZERO_X=1"}, // ';' would add a setting
	} {
		args := append([]string{"--domain", "example.com", "--alias", "S <support@example.com>", "--alias", "F <founder@example.com>", "--owners", "me@mail.example"}, bad...)
		if err := initEnv(args, io.Discard); err == nil {
			t.Errorf("init accepted %q", bad)
		}
	}
}

func TestDoctorShowsTheKeyExchangeToTheSMTPRelay(t *testing.T) {
	old := probeSMTP
	t.Cleanup(func() { probeSMTP = old })
	for _, tc := range []struct {
		name  string
		extra []string
		info  smtpout.TLSInfo
		err   error
		fail  bool
		want  string
	}{
		{name: "hybrid", info: smtpout.TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}, want: "ok   SMTP relay smtp.example.net: TLS 1.3, key exchange X25519MLKEM768 (post-quantum)"},
		{name: "classical", info: smtpout.TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519}, want: "no post-quantum key exchange on this hop"},
		{name: "required", extra: []string{"ALIASZERO_SMTP_PQ=require"}, info: smtpout.TLSInfo{Version: tls.VersionTLS12, Group: tls.CurveP256}, err: smtpout.ErrNotPostQuantum, fail: true, want: "mail would not go out"},
	} {
		probeSMTP = func(context.Context, smtpout.Relay) (smtpout.TLSInfo, error) { return tc.info, tc.err }
		var out bytes.Buffer
		if got := doctor([]string{"--env", writeEnv(t, t.TempDir(), tc.extra...)}, &out, quiet, fakeDNS{err: errors.New("offline")}); got != tc.fail {
			t.Fatalf("%s: failed=%v, want %v:\n%s", tc.name, got, tc.fail, out.String())
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s: want %q in:\n%s", tc.name, tc.want, out.String())
		}
	}
}

func TestDoctorChecksEveryDomain(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir, "ALIASZERO_MORE_DOMAINS=second.example")
	dns := fakeDNS{
		mx: []string{"route1.mx.cloudflare.net."},
		txt: map[string][]string{
			"_dmarc.example.com":     {"v=DMARC1; p=reject"},
			"_smtp._tls.example.com": {"v=TLSRPTv1; rua=mailto:t@example.com"},
		},
	}
	var out bytes.Buffer
	doctor([]string{"--env", env}, &out, quiet, dns)
	got := out.String()
	for _, want := range []string{
		"MX for second.example points to Cloudflare",
		"no DMARC record at _dmarc.second.example",
		"aliaszero mta-sts --domain second.example",
		"no TLS-RPT record at _smtp._tls.second.example",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("doctor does not say %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "_dmarc.example.com") || strings.Contains(got, "_smtp._tls.example.com") {
		t.Errorf("the main domain's records were reported missing:\n%s", got)
	}
}
