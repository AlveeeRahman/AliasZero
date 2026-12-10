package seal

import (
	"errors"
	"strings"
	"testing"
)

// Made by the AliasZero 1.x seal package (git show f9db22f:internal/seal/seal.go)
// with the key 00 01 02 .. 1f. A 2.x binary must open it unchanged.
const (
	v1Key   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	v1Value = "az1:Kro9FuxcO4Xg8djiaQhXR+k9bXEcBPYnS7H38b7GFhu21vy9bduUvn/Bd/l84zTJ4w"
	v1Index = "f5e990689598ac8443a6ad97ac7ed69dfbdb17f18e71b8ae8e128d40256e2df9"
)

func legacy(t *testing.T) Ring {
	t.Helper()
	k, err := ParseKey(v1Key)
	if err != nil {
		t.Fatal(err)
	}
	r, err := LegacyRing(k)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestA1xValueAndIndexStillWork(t *testing.T) {
	s, err := NewRing(legacy(t))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Open(v1Value, "thread:abc:customer_addr"); err != nil || got != "jane@customer.example" {
		t.Fatalf("1.x value: %q %v", got, err)
	}
	if s.Index("token", "abc") != v1Index {
		t.Fatal("blind index changed, lookups in an old database would miss")
	}
	if !strings.HasPrefix(s.Seal("x", "ad"), "az1:") {
		t.Fatal("an unrotated 1.x ring must keep writing az1, so going back to 1.x still works")
	}
}

func TestRotationReSealsWithTheNewKeyAndDropsTheOld(t *testing.T) {
	r := legacy(t)
	both, err := NewRing(r.WithNewKey())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(both.Seal("x", "ad"), "az2:"+both.ActiveID()+":") {
		t.Fatal("new values are not sealed with the new key")
	}
	if both.Current(v1Value) {
		t.Fatal("an az1 value counts as current after a rotation")
	}
	pt, err := both.Open(v1Value, "thread:abc:customer_addr")
	if err != nil {
		t.Fatal(err)
	}
	moved := both.Seal(pt, "thread:abc:customer_addr")
	if !both.Current(moved) {
		t.Fatal("re-sealed value is not current")
	}

	retired := r.WithNewKey()
	final, _ := NewRing(retired.Retired())
	if _, err := final.Open(v1Value, "thread:abc:customer_addr"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("the dropped 1.x key still opens: %v", err)
	}
	if final.Index("token", "abc") != v1Index {
		t.Fatal("rotation changed the blind index")
	}
	if retired.Retired().Legacy != nil {
		t.Fatal("legacy key kept after retiring")
	}
}

func TestRetiredRingStillOpensValuesOfItsOwnKey(t *testing.T) {
	r := NewRandomRing()
	s, _ := NewRing(r)
	v := s.Seal("hello", "row")
	s2, _ := NewRing(r.WithNewKey())
	if got, err := s2.Open(v, "row"); err != nil || got != "hello" {
		t.Fatalf("old key during rotation: %q %v", got, err)
	}
	s3, _ := NewRing(r.WithNewKey().Retired())
	if _, err := s3.Open(v, "row"); err == nil {
		t.Fatal("a value of a dropped key still opens")
	}
}

func TestRingTextRoundTripAndBadInput(t *testing.T) {
	r := NewRandomRing().WithNewKey()
	r.Legacy = legacy(t).Legacy
	got, err := ParseRing(r.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Marshal()) != string(r.Marshal()) {
		t.Fatal("ring changed on the way through text")
	}
	if l, err := ParseRing([]byte(v1Key + "\n")); err != nil || l.Legacy == nil {
		t.Fatalf("a 1.x key file must read as a ring: %v", err)
	}
	for _, bad := range []string{
		"",
		"not a key",
		ringHeader + "\nindex 00\n",
		ringHeader + "\nkey " + v1Key + "\n",   // no index key
		ringHeader + "\nindex " + v1Key + "\n", // no data key
		ringHeader + "\nindex " + v1Key + "\nfoo " + v1Key + "\n",
	} {
		if _, err := ParseRing([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAValueNamingAnUnknownKeyOrNoKeyIsRefused(t *testing.T) {
	s, _ := NewRing(NewRandomRing())
	for _, v := range []string{"az2:deadbeef:AAAA", "az2:nocolon", "az1:AAAA", "plain"} {
		if _, err := s.Open(v, "row"); err == nil {
			t.Errorf("opened %q", v)
		}
	}
}
