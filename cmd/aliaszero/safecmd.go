package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/AlveeeRahman/AliasZero/internal/config"
	"github.com/AlveeeRahman/AliasZero/internal/keystore"
	"github.com/AlveeeRahman/AliasZero/internal/outqueue"
	"github.com/AlveeeRahman/AliasZero/internal/pqc"
	"github.com/AlveeeRahman/AliasZero/internal/redact"
	"github.com/AlveeeRahman/AliasZero/internal/relay"
	"github.com/AlveeeRahman/AliasZero/internal/safecopy"
	"github.com/AlveeeRahman/AliasZero/internal/safenet"
	"github.com/AlveeeRahman/AliasZero/internal/server"
	"github.com/AlveeeRahman/AliasZero/internal/store"
)

// safeKeeper builds the safe copy keeper serve runs, or nil when
// ALIASZERO_SAFE_COPY is off. A keeper that can't run is an error, and serve
// then runs without it, so mail still flows.
func safeKeeper(cfg config.Config, st *store.Store, f keystore.Found, log *slog.Logger) (*safecopy.Keeper, error) {
	if cfg.SafeCopy == "" || cfg.SafeCopy == "off" {
		return nil, nil
	}
	to, err := recoveryPublic(cfg)
	if err != nil {
		return nil, err
	}
	if to == nil {
		return nil, errors.New("ALIASZERO_SAFE_COPY needs ALIASZERO_RECOVERY_PUBLIC_KEY")
	}
	if len(f.Ring.Signing) == 0 {
		return nil, errors.New("the key ring has no signing key yet, run: sudo aliaszero key migrate")
	}
	signer, err := pqc.SigningKeyFromSeed(f.Ring.Signing)
	if err != nil {
		return nil, err
	}
	k := &safecopy.Keeper{
		Dir: cfg.SafeDir, To: to, Signer: signer, Index: st, Log: log,
		MaxBytes: int64(cfg.SafeMaxMB) << 20, Keep: time.Duration(cfg.SafeDays) * 24 * time.Hour,
	}
	if cfg.SafeCopy == "post" || cfg.SafeCopy == "both" {
		secret, err := safecopy.ParseSecret(cfg.SafeSecret)
		if err != nil {
			return nil, fmt.Errorf("ALIASZERO_SAFE_SECRET %w", err)
		}
		k.Post = &safecopy.Poster{URL: cfg.SafeURL, Secret: secret, Client: safeClient(cfg)}
		k.PostOnly = cfg.SafeCopy == "post"
	}
	return k, nil
}

// safeClient is the client for the owner's endpoint: public addresses only,
// no redirects, unless ALIASZERO_SAFE_URL_PRIVATE=on lets it reach a private
// or loopback address, such as a VPS over a private link.
func safeClient(cfg config.Config) *http.Client {
	if !cfg.SafeURLPrivate {
		return safenet.Client(60 * time.Second)
	}
	return &http.Client{
		Timeout:       60 * time.Second,
		Transport:     &http.Transport{Proxy: nil, ForceAttemptHTTP2: true},
		CheckRedirect: safenet.NoRedirect,
	}
}

// safeGaveUp keeps a safe copy of a customer's mail the delivery queue
// removes, given up or refused for good.
func safeGaveUp(k *safecopy.Keeper, st *store.Store, log *slog.Logger) func(context.Context, store.Queued, error) {
	return func(ctx context.Context, q store.Queued, err error) {
		reason := safecopy.ReasonGivenUp
		if outqueue.Permanent(err) {
			reason = safecopy.ReasonRefused
		}
		var md interface{ MaybeDelivered() bool }
		c := safecopy.Copy{
			Kind: safecopy.KindQueued, Stage: safecopy.StageBuilt, Reason: reason, Detail: redact.Err(err),
			EnvFrom: q.From, Rcpt: q.Rcpt, MaybeSent: errors.As(err, &md) && md.MaybeDelivered(), Raw: q.Raw,
		}
		id, serr := k.Save(ctx, c, "queued "+q.ID)
		if serr != nil {
			st.AddEvent(ctx, "safe-not-kept", "")
			log.Error("no safe copy kept of a queued mail that was given up", "id", q.ID, "err", redact.Err(serr))
			return
		}
		st.AddEvent(ctx, "safe-kept", "")
		log.Info("safe copy of a queued mail that was given up", "queue_id", q.ID, "id", id)
	}
}

const safeUsage = `usage: aliaszero safe COMMAND
  list                                    list the safe copies
  open --recovery-key FILE ID             check and open a copy on this server and
                                          write it as ID.eml (--out FILE)
  open --recovery-key FILE --signer FILE COPY-FILE
                                          the same on your own computer, for a copy
                                          file. Also writes ID.resend
  resend --recovery-key FILE ID | COPY-FILE
  resend RESEND-FILE                      send a copy again: a mail as received
                                          goes through the running service, a
                                          queued mail goes back in the queue. A
                                          .resend file needs no recovery key here
  repost                                  post to your endpoint again, after a 410
                                          answer or when every retry failed
  drop ID                                 delete a copy
  secret                                  make a secret for ALIASZERO_SAFE_SECRET
Each takes --env FILE (default /etc/aliaszero/env), but secret and open of a
file. --signer is the key from aliaszero key show-signer, for copies made
before the signing key changed. --force sends a mail whose last send may have
arrived.`

// resendFile is what safe open writes next to the .eml on the owner's own
// computer: the opened copy, so safe resend on the server needs no recovery
// key there. The server checks it against the blind index of the copy's
// content, so only a copy it kept can be sent this way, unchanged.
type resendFile struct {
	Format string `json:"aliaszero_safe_resend"`
	safecopy.Copy
}

const resendFormat = "1"

// resendExt is the extension of a resend file.
const resendExt = ".resend"

func safeCmd(args []string, out io.Writer, log *slog.Logger) error {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if sub == "secret" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		fmt.Fprintln(out, "whsec_"+base64.StdEncoding.EncodeToString(b))
		fmt.Fprintln(out, "Put it in /etc/aliaszero/env as ALIASZERO_SAFE_SECRET and give the same value to your endpoint. Don't paste it anywhere else.")
		return nil
	}
	fs := flag.NewFlagSet("safe "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := fs.String("env", DefaultEnvFile, "")
	recKey := fs.String("recovery-key", "", "")
	outFile := fs.String("out", "", "")
	force := fs.Bool("force", false, "")
	signerPath := fs.String("signer", "", "")
	// Flags may come before or after the copy's id.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return errors.New(safeUsage)
		}
		if args = fs.Args(); len(args) == 0 {
			break
		}
		pos, args = append(pos, args[0]), args[1:]
	}
	switch sub {
	case "list", "repost":
		if len(pos) != 0 {
			return errors.New(safeUsage)
		}
	case "drop", "open", "resend":
		if len(pos) != 1 {
			return errors.New(safeUsage)
		}
	default:
		return errors.New(safeUsage)
	}

	// Everything named on the command line is read, and the output file is
	// made, before the database is opened: opening it can switch from root
	// to the database's owner, who must not be able to read your keys.
	var rk *pqc.RecipientKey
	var verify *pqc.VerifyKey
	var err error
	if *recKey != "" {
		if rk, err = readRecipientKey(*recKey); err != nil {
			return err
		}
	}
	if verify, err = readSigner(*signerPath); err != nil {
		return err
	}
	var given []byte
	arg := ""
	if len(pos) == 1 {
		arg = pos[0]
	}
	if (sub == "open" || sub == "resend") && givenFile(arg) {
		if given, err = os.ReadFile(arg); err != nil {
			return err
		}
	}
	if sub == "open" && given != nil {
		// On your own computer: no settings and no database.
		return safeOpenFile(arg, given, rk, verify, *outFile, out)
	}
	var outF *os.File
	if sub == "open" {
		id := strings.ToLower(strings.TrimSpace(arg))
		if !safecopy.ValidID(id) {
			return fmt.Errorf("%q is not a safe copy id or a copy file, see aliaszero safe list", arg)
		}
		if rk == nil {
			return errors.New(safeUsage)
		}
		p := *outFile
		if p == "" {
			p = id + ".eml"
		}
		if outF, err = os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil {
			return err
		}
		defer func() {
			if outF != nil {
				outF.Close()
				os.Remove(p)
			}
		}()
	}

	cfg, err := loadConfig(*env)
	if err != nil {
		return err
	}
	st, f, err := openStoreRing(cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	k := &safecopy.Keeper{Dir: cfg.SafeDir, Index: st, Log: log}
	switch sub {
	case "list":
		return safeList(ctx, st, out)
	case "repost":
		if err := safecopy.ClearGone(cfg.SafeDir); err != nil {
			return err
		}
		n, err := st.RepostSafeCopies(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "posts to your endpoint are on again, %d stopped copies are posted again within a minute\n", n)
		return nil
	case "drop":
		id := strings.ToLower(strings.TrimSpace(arg))
		if err := k.Drop(ctx, id); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no safe copy %s, see aliaszero safe list", id)
		} else if err != nil {
			return err
		}
		fmt.Fprintf(out, "deleted safe copy %s\n", id)
		return nil
	}

	c, err := safeLoad(ctx, st, f, k, arg, given, rk, verify)
	if err != nil {
		return err
	}
	if sub == "open" {
		if _, err := outF.Write(c.Raw); err != nil {
			return err
		}
		if err := outF.Close(); err != nil {
			return err
		}
		name := outF.Name()
		outF = nil
		safeSay(out, c, name, "")
		return nil
	}
	if err := safeResend(ctx, cfg, st, k, c, *force, out); err != nil {
		return err
	}
	if given != nil && !bytes.HasPrefix(given, []byte("aliaszero safe copy")) {
		fmt.Fprintf(out, "%s holds the mail in the clear. Delete it from this server now: rm %s\n", arg, arg)
	}
	return nil
}

// givenFile reports whether arg names a file rather than an id.
func givenFile(arg string) bool {
	if arg == "" || safecopy.ValidID(strings.ToLower(arg)) {
		return false
	}
	fi, err := os.Stat(arg)
	return err == nil && fi.Mode().IsRegular()
}

// safeLoad gets the copy that open or resend works on: by id from this
// server's folder, from a copy file, or from a resend file. Copies are
// checked against the server's signing key, resend files against the blind
// index of the content this server kept.
func safeLoad(ctx context.Context, st *store.Store, f keystore.Found, k *safecopy.Keeper, arg string, given []byte, rk *pqc.RecipientKey, verify *pqc.VerifyKey) (safecopy.Copy, error) {
	var c safecopy.Copy
	if given != nil && !bytes.HasPrefix(given, []byte("aliaszero safe copy")) {
		var r resendFile
		if err := json.Unmarshal(given, &r); err != nil || r.Format != resendFormat {
			return c, fmt.Errorf("%s is neither a safe copy nor a resend file from aliaszero safe open", arg)
		}
		c = r.Copy
		if err := c.Check(); err != nil {
			return c, err
		}
		ok, err := st.SafeContentIs(ctx, c.ID, safecopy.Hash(c))
		if errors.Is(err, store.ErrNotFound) {
			return c, fmt.Errorf("safe copy %s is no longer listed here, so a resend file for it can't be checked. Open the copy file with your recovery key instead", c.ID)
		}
		if err != nil {
			return c, err
		}
		if !ok {
			return c, fmt.Errorf("%s does not hold safe copy %s as this server kept it", arg, c.ID)
		}
		return c, nil
	}
	if rk == nil {
		return c, errors.New("this needs --recovery-key, or a .resend file made by aliaszero safe open on your own computer")
	}
	id := ""
	file := given
	if file == nil {
		id = strings.ToLower(strings.TrimSpace(arg))
		if !safecopy.ValidID(id) {
			return c, fmt.Errorf("%q is not a safe copy id or a file, see aliaszero safe list", arg)
		}
		if _, err := st.SafeCopyByID(ctx, id); errors.Is(err, store.ErrNotFound) {
			return c, fmt.Errorf("no safe copy %s, see aliaszero safe list", id)
		} else if err != nil {
			return c, err
		}
		var err error
		file, err = os.ReadFile(k.Path(id))
		if errors.Is(err, os.ErrNotExist) {
			return c, fmt.Errorf("the file of safe copy %s is not on this server. With ALIASZERO_SAFE_COPY=post it went to your endpoint: open %s%s there with aliaszero safe open, then copy %s%s here", id, id, safecopy.Ext, id, resendExt)
		}
		if err != nil {
			return c, err
		}
	}
	if verify == nil {
		if len(f.Ring.Signing) == 0 {
			return c, errors.New("the key ring has no signing key, so the copy's signature can't be checked. Pass --signer")
		}
		sk, err := pqc.SigningKeyFromSeed(f.Ring.Signing)
		if err != nil {
			return c, err
		}
		verify = sk.Public()
	}
	c, err := safecopy.Open(file, id, rk, verify)
	if errors.Is(err, pqc.ErrBadSignature) {
		return c, fmt.Errorf("%w. A copy made before the signing key changed needs the old key: --signer old-signer.pub", err)
	}
	return c, err
}

// safeResend sends a copy again.
func safeResend(ctx context.Context, cfg config.Config, st *store.Store, k *safecopy.Keeper, c safecopy.Copy, force bool, out io.Writer) error {
	row, rowErr := st.SafeCopyByID(ctx, c.ID)
	if rowErr != nil && !errors.Is(rowErr, store.ErrNotFound) {
		return rowErr
	}
	listed := rowErr == nil
	// forced says which check --force passed, so one --force given for
	// one reason does not pass another without a word.
	forced := func(why string) { fmt.Fprintf(out, "--force skips this check: %s\n", why) }
	if c.MaybeSent || (listed && row.MaybeSent) {
		if !force {
			return errors.New("a send of this mail may have arrived, since the answer to it was lost. Check with the person first, then add --force to send it again")
		}
		forced("a send of this mail may have arrived")
	}
	if c.Kind == safecopy.KindReply || c.Kind == safecopy.KindStart {
		// The relay takes the owner's own mail only for MaxReplyAge after
		// its Date (relay.go), so a resend after that would only be refused.
		written := c.Created
		if m, err := mail.ReadMessage(bytes.NewReader(c.Raw)); err == nil {
			if d, err := m.Header.Date(); err == nil {
				written = d
			}
		}
		if time.Since(written) > relay.MaxReplyAge-time.Hour {
			return fmt.Errorf("safe copy %s is your own mail from %s, and the relay takes your own mail only for %d days after you wrote it. Open it with aliaszero safe open and send it again from your mail app", c.ID, written.Local().Format("2006-01-02"), int(relay.MaxReplyAge.Hours()/24))
		}
	}
	switch c.Stage {
	case safecopy.StageReceived:
		sent, err := safeResendInbound(ctx, cfg, c, out)
		if err != nil || !sent {
			return err
		}
		// The service removes the copy itself when it keeps copies. This
		// covers one where safe copy was turned off since.
		if err := k.Drop(ctx, c.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return nil
	case safecopy.StageBuilt:
		if !cfg.CanDirect() {
			return errors.New("this copy came from the delivery queue, which only runs when the service sends mail itself (ALIASZERO_SEND=direct or exit)")
		}
		// The queue has no duplicate check, so a queued mail is put back
		// only while its row says it was not put back before. The row is
		// marked first, so two runs at once can't both put it back, and the
		// copy is removed only once the queue has the mail.
		if !listed {
			if !force {
				return fmt.Errorf("safe copy %s is no longer listed here, so it may have been sent again already. Check with the person first, then add --force", c.ID)
			}
			forced("the copy is no longer listed here")
		}
		// took is whether this run set the row's resent mark, so only this
		// run's own mark is given back when it stops.
		took := false
		if listed {
			var err error
			if took, err = st.TakeSafeResend(ctx, c.ID); err != nil {
				return err
			}
			if !took {
				if !force {
					return fmt.Errorf("safe copy %s was put back in the queue before. Check with the person first, then add --force", c.ID)
				}
				forced("the copy was put back in the queue before")
			}
		}
		// The queue does not check the list of stopped addresses, so it is
		// checked here, as the relay checks it before a reply.
		sup, err := st.Suppressed(ctx, c.Rcpt)
		switch {
		case err == nil && !force:
			if took {
				st.GiveBackSafeResend(ctx, c.ID)
			}
			return fmt.Errorf("the address of safe copy %s gets no more mail since %s (%s, see aliaszero suppressed). Add --force to send it anyway", c.ID, sup.At.Local().Format("2006-01-02"), sup.Reason)
		case err == nil:
			forced(fmt.Sprintf("the address gets no more mail since %s (%s)", sup.At.Local().Format("2006-01-02"), sup.Reason))
		case !errors.Is(err, store.ErrNotFound):
			if took {
				st.GiveBackSafeResend(ctx, c.ID)
			}
			return err
		}
		qid, err := st.Enqueue(ctx, c.EnvFrom, c.Rcpt, c.Raw, "sent again by aliaszero safe resend", time.Now())
		if err != nil {
			if took {
				st.GiveBackSafeResend(ctx, c.ID)
			}
			return fmt.Errorf("the mail could not be put back in the queue, the copy stays: %w", err)
		}
		if err := k.Drop(ctx, c.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			log := fmt.Sprintf("the mail is back in the queue as %s, but the copy could not be removed (%v). Drop it with aliaszero safe drop %s", qid, err, c.ID)
			return errors.New(log)
		}
		fmt.Fprintf(out, "safe copy %s is back in the delivery queue as %s and the copy is removed. The queue sends it as it was built, within a minute (aliaszero queue shows it)\n", c.ID, qid)
		return nil
	}
	return fmt.Errorf("safe copy %s has an unknown stage %q", c.ID, c.Stage)
}

// safeOpenFile opens a copy file on the owner's own computer. The signature
// is always checked, so it needs the server's public signing key. It writes
// the mail as ID.eml and the resend file as ID.resend.
func safeOpenFile(path string, file []byte, rk *pqc.RecipientKey, verify *pqc.VerifyKey, outFile string, out io.Writer) error {
	if rk == nil || verify == nil {
		return errors.New("usage: aliaszero safe open --recovery-key FILE --signer FILE [--out FILE] COPY-FILE (--signer is the key from aliaszero key show-signer)")
	}
	c, err := safecopy.Open(file, "", rk, verify)
	if err != nil {
		return err
	}
	// A file named for a copy must hold that copy.
	if base, ok := strings.CutSuffix(filepath.Base(path), safecopy.Ext); ok && safecopy.ValidID(base) && base != c.ID {
		return fmt.Errorf("the file is named %s but holds copy %s", base, c.ID)
	}
	p := outFile
	if p == "" {
		p = c.ID + ".eml"
	}
	if err := writeNew(p, c.Raw, 0o600); err != nil {
		return err
	}
	rf, err := json.MarshalIndent(resendFile{Format: resendFormat, Copy: c}, "", " ")
	if err != nil {
		return err
	}
	rp := strings.TrimSuffix(p, ".eml") + resendExt
	if err := writeNew(rp, rf, 0o600); err != nil {
		return err
	}
	safeSay(out, c, p, rp)
	return nil
}

func safeSay(out io.Writer, c safecopy.Copy, eml, resend string) {
	fmt.Fprintf(out, "safe copy %s: a %s, %s when kept on %s\n  envelope from: %s\n  to: %s\n  answer then: %s\nwrote the mail to %s\n",
		c.ID, c.Kind, c.Reason, c.Created.Local().Format("2006-01-02 15:04"), oneLine(c.EnvFrom), oneLine(c.Rcpt), oneLine(c.Detail), eml)
	if resend != "" {
		fmt.Fprintf(out, "To send it again without bringing your recovery key to the server, copy %s there and run: sudo aliaszero safe resend %s\n", resend, filepath.Base(resend))
		fmt.Fprintf(out, "%s and %s hold the mail in the clear. Delete both when you are done, here and on the server\n", eml, resend)
		return
	}
	fmt.Fprintf(out, "%s holds the mail in the clear. Delete it when you are done\n", eml)
}

// oneLine keeps a value from a copy on one line of the terminal, without
// control or format characters, such as one that turns text backwards.
func oneLine(v string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsGraphic(r) {
			return ' '
		}
		return r
	}, v)
}

func safeList(ctx context.Context, st *store.Store, out io.Writer) error {
	list, err := st.SafeCopies(ctx, 500)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(out, "no safe copies")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tREASON\tTRIES\tSIZE\tKEPT\tENDPOINT")
	for _, c := range list {
		post := c.Post
		if post == "" {
			post = "-"
		}
		size := strconv.FormatInt(c.Size/1024+1, 10) + " KB"
		if !c.Here {
			size = "posted, not here"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", c.ID, c.Kind, c.Reason, c.Tries, size, c.Created.Local().Format("2006-01-02 15:04"), post)
	}
	return tw.Flush()
}

// safeResendInbound hands a copy as received to the running service's
// inbound route, signed as the Cloudflare Worker signs, so it goes through
// every check again, and the relay's duplicate check drops a mail a later
// try already delivered. It reports whether the mail went out this time.
func safeResendInbound(ctx context.Context, cfg config.Config, c safecopy.Copy, out io.Writer) (bool, error) {
	u, err := inboundURL(cfg.Listen)
	if err != nil {
		return false, err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	// A fresh nonce of its own, so the replay check never takes this
	// resend for the request before it (server.ResendHeader).
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return false, err
	}
	nonce := hex.EncodeToString(n)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(c.Raw))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "message/rfc822")
	req.Header.Set("User-Agent", "aliaszero-safe-resend/1")
	req.Header.Set("X-AliasZero-Timestamp", ts)
	req.Header.Set("X-AliasZero-From", c.EnvFrom)
	req.Header.Set("X-AliasZero-To", c.Rcpt)
	req.Header.Set(server.ResendHeader, nonce)
	req.Header.Set("X-AliasZero-Signature", server.SignResend([]byte(cfg.Secret), ts, nonce, c.EnvFrom, c.Rcpt, c.Raw))
	cl := &http.Client{Timeout: server.RelayTime + time.Minute, Transport: &http.Transport{Proxy: nil}, CheckRedirect: safenet.NoRedirect}
	res, err := cl.Do(req)
	if err != nil {
		return false, fmt.Errorf("the service did not answer at %s, is it running? The copy stays: %w", u, err)
	}
	defer res.Body.Close()
	var ans map[string]string
	json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&ans)
	status := ans["status"]
	switch {
	case res.StatusCode == http.StatusOK && (status == string(relay.Forwarded) || status == string(relay.Replied)):
		fmt.Fprintf(out, "safe copy %s sent again (%s). The copy is removed\n", c.ID, status)
		return true, nil
	case res.StatusCode == http.StatusOK && status == string(relay.Held):
		fmt.Fprintf(out, "safe copy %s: the relay held the mail this time, aliaszero held shows it. The copy stays\n", c.ID)
	case res.StatusCode == http.StatusOK && status == string(relay.Dropped):
		fmt.Fprintf(out, "safe copy %s: the relay did not send it, most often because a later try of the same mail was delivered already and one mail is never sent twice. The copy stays: check, then aliaszero safe drop %s\n", c.ID, c.ID)
	case res.StatusCode == http.StatusOK:
		fmt.Fprintf(out, "safe copy %s: the service answered %q, the copy stays\n", c.ID, status)
	case res.StatusCode == http.StatusUnprocessableEntity:
		return false, fmt.Errorf("the relay refused it again: %s. The copy stays", ans["reject"])
	default:
		return false, fmt.Errorf("the relay could not take it now (%d %s), try again later. The copy stays", res.StatusCode, ans["error"])
	}
	return false, nil
}

// inboundURL is the inbound route of the service on this machine.
func inboundURL(listen string) (string, error) {
	h, p, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("ALIASZERO_LISTEN %q: %w", listen, err)
	}
	switch h {
	case "", "0.0.0.0":
		h = "127.0.0.1"
	case "::":
		h = "::1"
	}
	return (&url.URL{Scheme: "http", Host: net.JoinHostPort(h, p), Path: "/inbound"}).String(), nil
}

// safeDoctor says what safe copy does and how many copies there are.
func safeDoctor(cfg config.Config, st *store.Store, say func(level, msg string, a ...any)) {
	if cfg.SafeCopy == "" || cfg.SafeCopy == "off" {
		say("ok", "safe copy: off, mail that can't be delivered waits at the sending server or bounces (ALIASZERO_SAFE_COPY)")
		return
	}
	if _, err := recoveryPublic(cfg); err != nil {
		say("FAIL", "safe copy: %v", err)
	}
	where := "in " + cfg.SafeDir
	switch cfg.SafeCopy {
	case "post":
		where = "posted to " + hostOf(cfg.SafeURL) + " and removed here once taken"
	case "both":
		where = "in " + cfg.SafeDir + " and posted to " + hostOf(cfg.SafeURL)
	}
	say("ok", "safe copy: on, mail that can't be delivered is sealed to your recovery key and kept %d days %s", cfg.SafeDays, where)
	if (cfg.SafeCopy == "post" || cfg.SafeCopy == "both") && safecopy.EndpointGone(cfg.SafeDir, cfg.SafeURL) {
		say("FAIL", "safe copy: %s answered 410 Gone, so no copies are posted to it. They stay on this server. Run aliaszero safe repost once it works again", hostOf(cfg.SafeURL))
	}
	if st == nil {
		return
	}
	n, bytes, oldest, err := st.SafeTotals(context.Background())
	if err != nil {
		say("WARN", "safe copy: can't read the list: %v", err)
		return
	}
	if n == 0 {
		say("ok", "safe copy: no copies kept")
		return
	}
	say("WARN", "safe copy: %d mail(s) not delivered are kept, %d MB here, the oldest from %s. aliaszero safe list shows them", n, bytes>>20, oldest.Local().Format("2006-01-02"))
	if stopped, err := st.SafeCopies(context.Background(), 500); err == nil {
		k := 0
		for _, c := range stopped {
			if c.Post == store.SafePostStopped {
				k++
			}
		}
		if k > 0 {
			say("WARN", "safe copy: %d copies were not taken by your endpoint after every retry. They stay on this server, and aliaszero safe repost posts them again", k)
		}
	}
}

// safeSummary is the line aliaszero check prints.
func safeSummary(cfg config.Config) string {
	switch cfg.SafeCopy {
	case "dir":
		return fmt.Sprintf("safe copy: mail that can't be delivered is sealed to the recovery key and kept %d days in %s (ALIASZERO_SAFE_COPY=dir)", cfg.SafeDays, cfg.SafeDir)
	case "post":
		return fmt.Sprintf("safe copy: mail that can't be delivered is sealed to the recovery key and posted to %s, then removed here (ALIASZERO_SAFE_COPY=post)", hostOf(cfg.SafeURL))
	case "both":
		return fmt.Sprintf("safe copy: mail that can't be delivered is sealed to the recovery key, kept %d days in %s and posted to %s (ALIASZERO_SAFE_COPY=both)", cfg.SafeDays, cfg.SafeDir, hostOf(cfg.SafeURL))
	}
	return "safe copy: off (ALIASZERO_SAFE_COPY)"
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil && p.Host != "" {
		return p.Host
	}
	return "your endpoint"
}
