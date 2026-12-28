package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSafeCopySettings(t *testing.T) {
	secret := "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	with := func(extra map[string]string) map[string]string {
		m := base()
		m["ALIASZERO_DB_PATH"] = "/var/lib/aliaszero/aliaszero.db"
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	c, err := Load(env(with(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if c.SafeCopy != "off" || c.SafeDir != "/var/lib/aliaszero/safe" || c.SafeDays != 30 || c.SafeMaxMB != 1024 {
		t.Fatalf("defaults %q %q %d %d", c.SafeCopy, c.SafeDir, c.SafeDays, c.SafeMaxMB)
	}
	good := []map[string]string{
		{"ALIASZERO_SAFE_COPY": "dir", "ALIASZERO_RECOVERY_PUBLIC_KEY": "/etc/aliaszero/recovery.pub"},
		{"ALIASZERO_SAFE_COPY": "both", "ALIASZERO_RECOVERY_PUBLIC_KEY": "/etc/aliaszero/recovery.pub",
			"ALIASZERO_SAFE_URL": "https://wp.example/wp-json/aliaszero/v1/safe", "ALIASZERO_SAFE_SECRET": secret,
			"ALIASZERO_SAFE_DAYS": "7", "ALIASZERO_SAFE_MAX_MB": "64"},
		{"ALIASZERO_SAFE_COPY": "post", "ALIASZERO_RECOVERY_PUBLIC_KEY": "/etc/aliaszero/recovery.pub",
			"ALIASZERO_SAFE_URL": "https://10.0.0.5/safe", "ALIASZERO_SAFE_SECRET": secret, "ALIASZERO_SAFE_URL_PRIVATE": "on"},
	}
	for _, g := range good {
		if _, err := Load(env(with(g))); err != nil {
			t.Errorf("%v refused: %v", g, err)
		}
	}
	key := map[string]string{"ALIASZERO_RECOVERY_PUBLIC_KEY": "/etc/aliaszero/recovery.pub"}
	bad := map[string]map[string]string{
		"ALIASZERO_SAFE_COPY":           {"ALIASZERO_SAFE_COPY": "yes"},
		"ALIASZERO_RECOVERY_PUBLIC_KEY": {"ALIASZERO_SAFE_COPY": "dir"},
		"ALIASZERO_SAFE_DIR":            {"ALIASZERO_SAFE_COPY": "dir", "ALIASZERO_SAFE_DIR": "safe"},
		"ALIASZERO_SAFE_URL":            {"ALIASZERO_SAFE_COPY": "post", "ALIASZERO_SAFE_SECRET": secret},
		"ALIASZERO_SAFE_SECRET":         {"ALIASZERO_SAFE_COPY": "post", "ALIASZERO_SAFE_URL": "https://wp.example/safe", "ALIASZERO_SAFE_SECRET": "hunter2"},
		"ALIASZERO_SAFE_DAYS":           {"ALIASZERO_SAFE_DAYS": "0"},
		"ALIASZERO_SAFE_MAX_MB":         {"ALIASZERO_SAFE_MAX_MB": "8"},
		"ALIASZERO_SAFE_URL_PRIVATE":    {"ALIASZERO_SAFE_URL_PRIVATE": "maybe"},
	}
	for name, m := range bad {
		if name != "ALIASZERO_RECOVERY_PUBLIC_KEY" && m["ALIASZERO_SAFE_COPY"] != "" && m["ALIASZERO_SAFE_COPY"] != "yes" {
			for k, v := range key {
				m[k] = v
			}
		}
		_, err := Load(env(with(m)))
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, u := range []string{"http://wp.example/safe", "https://user:pw@wp.example/safe", "https://wp.example/safe#x", "https:///safe"} {
		m := with(key)
		m["ALIASZERO_SAFE_COPY"], m["ALIASZERO_SAFE_URL"], m["ALIASZERO_SAFE_SECRET"] = "post", u, secret
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ALIASZERO_SAFE_URL") {
			t.Errorf("%s accepted: %v", u, err)
		}
	}
}
