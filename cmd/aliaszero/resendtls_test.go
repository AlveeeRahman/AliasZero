package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeResend serves the two Domains API calls resend-tls makes. tls is the
// field GET /domains/{id} returns; empty leaves it out.
func fakeResend(t *testing.T, tls string, status int, patched *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer re_test" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if status != 0 {
			w.WriteHeader(status)
			io.WriteString(w, `{"statusCode":401,"message":"This API key is restricted to only send emails","name":"restricted_api_key"}`)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/domains":
			io.WriteString(w, `{"data":[{"id":"d-other","name":"other.example"},{"id":"d-1","name":"example.com"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/domains/d-1":
			d := map[string]any{"id": "d-1", "name": "example.com"}
			if tls != "" {
				d["tls"] = tls
			}
			json.NewEncoder(w).Encode(d)
		case r.Method == http.MethodPatch && r.URL.Path == "/domains/d-1":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			*patched = body["tls"]
			io.WriteString(w, `{"id":"d-1","object":"domain"}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	old := resendAPI
	resendAPI = srv.URL
	t.Cleanup(func() { resendAPI = old; srv.Close() })
}

func resendEnv(t *testing.T) string {
	return writeEnv(t, t.TempDir(), "ALIASZERO_SMTP_HOST=smtp.resend.com", "ALIASZERO_SMTP_PASSWORD=re_test")
}

func TestResendTLSShowsAndSetsTheSetting(t *testing.T) {
	var patched string
	fakeResend(t, "opportunistic", 0, &patched)
	env := resendEnv(t)
	var out bytes.Buffer
	if err := resendTLSCmd([]string{"--env", env}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "example.com: TLS opportunistic") || patched != "" {
		t.Fatalf("show: %q, patched %q", out.String(), patched)
	}
	out.Reset()
	if err := resendTLSCmd([]string{"--env", env, "--set", "enforced"}, &out); err != nil {
		t.Fatal(err)
	}
	if patched != "enforced" || !strings.Contains(out.String(), "TLS set to enforced") {
		t.Fatalf("set: %q, patched %q", out.String(), patched)
	}
}

func TestResendTLSRefusesOtherValuesAndOtherRelays(t *testing.T) {
	if err := resendTLSCmd([]string{"--env", resendEnv(t), "--set", "off"}, io.Discard); err == nil {
		t.Error("--set off accepted")
	}
	err := resendTLSCmd([]string{"--env", writeEnv(t, t.TempDir())}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not smtp.resend.com") {
		t.Errorf("other relay: %v", err)
	}
}

func TestResendTLSDoctorLine(t *testing.T) {
	for _, tc := range []struct {
		name, tls string
		status    int
		want      string
	}{
		{name: "enforced", tls: "enforced", want: "ok   Resend to receiving servers: TLS enforced"},
		{name: "opportunistic", tls: "opportunistic", want: "WARN Resend to receiving servers: TLS opportunistic"},
		{name: "not reported", want: "info Resend to receiving servers: Resend's API does not show"},
		{name: "sending-only key", status: http.StatusUnauthorized, want: "info Resend to receiving servers: this API key can only send mail"},
	} {
		var patched string
		fakeResend(t, tc.tls, tc.status, &patched)
		cfg, err := loadConfig(resendEnv(t))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		resendTLSDoctor(cfg, func(level, msg string, a ...any) {
			fmt.Fprintf(&out, "%-4s %s\n", level, fmt.Sprintf(msg, a...))
		})
		if !strings.Contains(out.String(), tc.want) {
			t.Errorf("%s: want %q in %q", tc.name, tc.want, out.String())
		}
		if patched != "" {
			t.Errorf("%s: doctor changed the setting", tc.name)
		}
	}
}
