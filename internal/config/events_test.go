package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

func eventsEnv(service, password, key string) map[string]string {
	m := base()
	m["ALIASZERO_EVENTS_SERVICE"] = service
	m["ALIASZERO_EVENTS_PASSWORD"] = password
	m["ALIASZERO_EVENTS_SIGNING_KEY"] = key
	return m
}

func sendgridTestKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

var eventsPassword = strings.Repeat("p", 32)

func TestProviderEventsAreOffByDefault(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil || c.EventsService != "" || c.EventsPassword != "" || c.EventsSigningKey != "" {
		t.Fatalf("%q %v", c.EventsService, err)
	}
	// The retired setting from earlier 2.0 builds switches nothing on.
	m := base()
	m["ALIASZERO_EVENTS_SECRET"] = "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	c, err = Load(env(m))
	if err != nil || c.EventsService != "" || c.EventsSigningKey != "" {
		t.Fatalf("retired secret: %q %q %v", c.EventsService, c.EventsSigningKey, err)
	}
}

func TestEachProviderLoadsWithItsKey(t *testing.T) {
	good := map[string]string{
		"resend":   "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 24)),
		"postmark": "",
		"mailgun":  "0123456789abcdef0123456789abcdef",
		"sendgrid": sendgridTestKey(t),
	}
	for svc, key := range good {
		c, err := Load(env(eventsEnv(strings.ToUpper(svc), eventsPassword, key)))
		if err != nil || c.EventsService != svc || c.EventsPassword != eventsPassword || c.EventsSigningKey != key {
			t.Errorf("%s: %q %v", svc, c.EventsService, err)
		}
	}
	// A key pasted with PEM lines works too.
	pem := "-----BEGIN PUBLIC KEY-----\n" + sendgridTestKey(t) + "\n-----END PUBLIC KEY-----"
	if _, err := Load(env(eventsEnv("sendgrid", eventsPassword, pem))); err != nil {
		t.Errorf("sendgrid PEM: %v", err)
	}
}

func TestBadEventSettingsAreRefused(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	resend := "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 24))
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"unknown service":       {eventsEnv("ses", eventsPassword, ""), "ALIASZERO_EVENTS_SERVICE must be resend, postmark, mailgun or sendgrid"},
		"no password":           {eventsEnv("postmark", "", ""), "ALIASZERO_EVENTS_PASSWORD must be at least 32 characters"},
		"short password":        {eventsEnv("postmark", "short", ""), "ALIASZERO_EVENTS_PASSWORD must be at least 32 characters"},
		"password with space":   {eventsEnv("postmark", eventsPassword+" x", ""), "ALIASZERO_EVENTS_PASSWORD must be at least 32 characters"},
		"password alone":        {eventsEnv("", eventsPassword, ""), "do nothing without ALIASZERO_EVENTS_SERVICE"},
		"key alone":             {eventsEnv("", "", resend), "do nothing without ALIASZERO_EVENTS_SERVICE"},
		"postmark with a key":   {eventsEnv("postmark", eventsPassword, "abc"), "must be empty for postmark"},
		"resend without key":    {eventsEnv("resend", eventsPassword, ""), "Resend webhook's signing secret"},
		"resend without prefix": {eventsEnv("resend", eventsPassword, base64.StdEncoding.EncodeToString(make([]byte, 24))), "Resend webhook's signing secret"},
		"resend bad base64":     {eventsEnv("resend", eventsPassword, "whsec_!!!"), "Resend webhook's signing secret"},
		"resend short key":      {eventsEnv("resend", eventsPassword, "whsec_"+base64.StdEncoding.EncodeToString([]byte("short"))), "Resend webhook's signing secret"},
		"mailgun without key":   {eventsEnv("mailgun", eventsPassword, ""), "Mailgun's HTTP webhook signing key"},
		"mailgun short key":     {eventsEnv("mailgun", eventsPassword, "abc"), "Mailgun's HTTP webhook signing key"},
		"sendgrid without key":  {eventsEnv("sendgrid", eventsPassword, ""), "SendGrid Event Webhook verification key"},
		"sendgrid not base64":   {eventsEnv("sendgrid", eventsPassword, "not base64!"), "SendGrid Event Webhook verification key"},
		"sendgrid rsa key":      {eventsEnv("sendgrid", eventsPassword, base64.StdEncoding.EncodeToString(rsaDER)), "SendGrid Event Webhook verification key"},
		"sendgrid p384 key":     {eventsEnv("sendgrid", eventsPassword, base64.StdEncoding.EncodeToString(p384DER)), "SendGrid Event Webhook verification key"},
	}
	for name, c := range cases {
		_, err := Load(env(c.env))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: more than one error line: %v", name, err)
		}
	}
}
