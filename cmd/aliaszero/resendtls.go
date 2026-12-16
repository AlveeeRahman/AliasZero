package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/config"
)

// Resend sends with opportunistic TLS unless the sending domain is set to
// enforced TLS (resend.com/docs/dashboard/domains/tls): opportunistic
// falls back to plain text when the receiving server offers no TLS. This
// file reads and sets that per-domain setting through Resend's Domains API.

// resendAPI is the Domains API base URL. Tests replace it.
var resendAPI = "https://api.resend.com"

var errRestrictedKey = errors.New("this API key can only send mail, so it can't read or change domain settings: use a full-access key once (--key-env) or the Resend dashboard, Domains > your domain > Configuration > TLS")

type resendDomain struct {
	ID   string  `json:"id"`
	Name string  `json:"name"`
	TLS  *string `json:"tls"`
}

func isResend(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), "smtp.resend.com")
}

func resendCall(ctx context.Context, key, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, resendAPI+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		if strings.Contains(string(b), "restricted") {
			return errRestrictedKey
		}
		return fmt.Errorf("Resend refused the API key (%d)", res.StatusCode)
	case res.StatusCode/100 != 2:
		return fmt.Errorf("Resend answered %d: %.200s", res.StatusCode, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// resendDomainTLS finds name among the key's domains and returns it, with
// TLS nil when the API does not report the setting.
func resendDomainTLS(ctx context.Context, key, name string) (resendDomain, error) {
	var list struct {
		Data []resendDomain `json:"data"`
	}
	if err := resendCall(ctx, key, http.MethodGet, "/domains", nil, &list); err != nil {
		return resendDomain{}, err
	}
	for _, d := range list.Data {
		if strings.EqualFold(d.Name, name) {
			var full resendDomain
			if err := resendCall(ctx, key, http.MethodGet, "/domains/"+d.ID, nil, &full); err != nil {
				return resendDomain{}, err
			}
			if full.ID == "" {
				full.ID, full.Name = d.ID, d.Name
			}
			return full, nil
		}
	}
	return resendDomain{}, fmt.Errorf("%s is not a domain on this Resend account", name)
}

// resendTLSCmd is aliaszero resend-tls [--set enforced|opportunistic].
func resendTLSCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("resend-tls", flag.ContinueOnError)
	env := fs.String("env", DefaultEnvFile, "settings file, read as KEY=value lines")
	set := fs.String("set", "", "enforced or opportunistic; empty only shows the setting")
	keyEnv := fs.String("key-env", "", "environment variable holding a full-access Resend API key (default: ALIASZERO_SMTP_PASSWORD from the settings)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *set != "" && *set != "enforced" && *set != "opportunistic" {
		return errors.New("--set must be enforced or opportunistic")
	}
	cfg, err := loadConfig(*env)
	if err != nil {
		return err
	}
	if !isResend(cfg.SMTPHost) {
		return fmt.Errorf("ALIASZERO_SMTP_HOST is %s, not smtp.resend.com: ask your provider how to require TLS to receiving servers (often called enforced TLS)", cfg.SMTPHost)
	}
	key := cfg.SMTPPassword
	if *keyEnv != "" {
		if key = os.Getenv(*keyEnv); key == "" {
			return fmt.Errorf("%s is empty", *keyEnv)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, dom := range append([]string{cfg.Domain}, cfg.MoreDomains...) {
		d, err := resendDomainTLS(ctx, key, dom)
		if err != nil {
			return fmt.Errorf("%s: %w", dom, err)
		}
		if *set != "" {
			if err := resendCall(ctx, key, http.MethodPatch, "/domains/"+d.ID, map[string]string{"tls": *set}, nil); err != nil {
				return fmt.Errorf("%s: %w", dom, err)
			}
			fmt.Fprintf(out, "%s: TLS set to %s\n", dom, *set)
			continue
		}
		fmt.Fprintf(out, "%s: %s\n", dom, describeResendTLS(d.TLS))
	}
	return nil
}

func describeResendTLS(tls *string) string {
	switch {
	case tls == nil:
		return "Resend's API does not show the TLS setting; see Domains > your domain > Configuration > TLS, or run aliaszero resend-tls --set enforced"
	case *tls == "enforced":
		return "TLS enforced: mail is not sent to a server without TLS"
	default:
		return fmt.Sprintf("TLS %s: Resend sends in plain text when the receiving server has no TLS. aliaszero resend-tls --set enforced changes it", *tls)
	}
}

// resendTLSDoctor is doctor's line for the hop from the SMTP relay to the
// receiving server. Tests replace it.
var resendTLSDoctor = func(cfg config.Config, say func(level, msg string, a ...any)) {
	if !isResend(cfg.SMTPHost) {
		say("info", "SMTP relay %s to receiving servers: ask your provider to require TLS (often called enforced TLS), so mail is never sent in plain text", cfg.SMTPHost)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	d, err := resendDomainTLS(ctx, cfg.SMTPPassword, cfg.Domain)
	switch {
	case errors.Is(err, errRestrictedKey):
		say("info", "Resend to receiving servers: %v", err)
	case err != nil:
		say("WARN", "could not read Resend's TLS setting for %s: %v", cfg.Domain, err)
	case d.TLS != nil && *d.TLS == "enforced":
		say("ok", "Resend to receiving servers: %s", describeResendTLS(d.TLS))
	case d.TLS != nil:
		say("WARN", "Resend to receiving servers: %s", describeResendTLS(d.TLS))
	default:
		say("info", "Resend to receiving servers: %s", describeResendTLS(d.TLS))
	}
}
