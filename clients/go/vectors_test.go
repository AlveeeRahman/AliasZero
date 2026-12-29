package aliaszero

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// clientVectors are the cases every client must answer the same, in
// internal/server/testdata/client-vectors.json.
type clientVectors struct {
	Prefix        string `json:"prefix"`
	SupportDomain string `json:"support_domain"`
	Support       string `json:"support"`
	Now           int64  `json:"now"`
	Start         []struct{ Customer, As, Want string }
	Email         []struct {
		Email string
		Valid bool
	}
	Own []struct {
		Email string
		Own   bool
	}
	Verify []struct {
		Name, Ts, Signature string
		Want                bool
	}
	Case []struct {
		Prefix        string `json:"prefix"`
		SupportDomain string `json:"support_domain"`
		Customer      string
		Want          string
	}
}

func loadClientVectors(t *testing.T) clientVectors {
	t.Helper()
	b, err := os.ReadFile("../../internal/server/testdata/client-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v clientVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSharedClientVectors(t *testing.T) {
	v := loadClientVectors(t)
	for _, c := range v.Start {
		if got := StartAddressAs(v.Prefix, v.SupportDomain, c.Customer, c.As); got != c.Want {
			t.Errorf("start %+q as %+q: got %+q, want %+q", c.Customer, c.As, got, c.Want)
		}
	}
	for _, c := range v.Case {
		if got := StartAddress(c.Prefix, c.SupportDomain, c.Customer); got != c.Want {
			t.Errorf("start %q %q %q: got %q, want %q", c.Prefix, c.SupportDomain, c.Customer, got, c.Want)
		}
	}
	for _, c := range v.Email {
		ct := Contact{Name: "n", Email: c.Email, Message: "m"}.Clean()
		_, bad := ct.Errors()["email"]
		if bad == c.Valid {
			t.Errorf("email %+q: valid %v, want %v", c.Email, !bad, c.Valid)
		}
	}
	for _, c := range v.Own {
		d := domainOfAddr(c.Email)
		if own := d != "" && d == domainOfAddr(v.Support); own != c.Own {
			t.Errorf("own %+q: got %v, want %v", c.Email, own, c.Own)
		}
	}
	b, err := os.ReadFile("../../internal/server/testdata/signature.json")
	if err != nil {
		t.Fatal(err)
	}
	var sig struct{ Body, From, Secret, To string }
	if err := json.Unmarshal(b, &sig); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Verify {
		if got := VerifySignature(sig.Secret, c.Ts, sig.From, sig.To, c.Signature, []byte(sig.Body), time.Unix(v.Now, 0)); got != c.Want {
			t.Errorf("verify %s: got %v, want %v", c.Name, got, c.Want)
		}
	}
}
