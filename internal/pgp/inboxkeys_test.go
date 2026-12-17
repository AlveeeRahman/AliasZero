package pgp

import (
	"bytes"
	"net/textproto"
	"testing"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// Each mailbox that gets forwards has its own key. A forward is encrypted to
// the key of the mailbox it goes to, and a mailbox without a key gets it
// plain, never encrypted to another mailbox's key it could not open.
func TestForwardsAreEncryptedToTheKeyOfTheirOwnMailbox(t *testing.T) {
	protonPriv := genKey(t, crypto.PGP(), "owner@proton.example")
	outlookPriv := genKey(t, crypto.PGP(), "boss@outlook.example")
	protonKey, err := ParseKey(armoredPublic(t, protonPriv), now)
	if err != nil {
		t.Fatal(err)
	}
	outlookKey, err := ParseKey(armoredPublic(t, outlookPriv), now)
	if err != nil {
		t.Fatal(err)
	}
	p := &Policy{
		OwnerKeys: map[string]*Key{"owner@proton.example": protonKey, "boss@outlook.example": outlookKey},
		Now:       func() time.Time { return now },
	}
	plain := func() textproto.MIMEHeader {
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", "text/plain; charset=utf-8")
		return h
	}
	body := []byte("Where is my order?\r\n")

	for box, priv := range map[string]*crypto.Key{"owner@proton.example": protonPriv, "Boss@Outlook.example": outlookPriv} {
		h, b, note, err := p.ForOwner(box, plain(), body)
		if err != nil || !Encrypted(h, b) {
			t.Fatalf("%s: not encrypted (%q, %v)", box, note, err)
		}
		if inner := decrypt(t, priv, h, b); !bytes.Contains(inner, []byte("Where is my order?")) {
			t.Fatalf("%s: its own key does not open it", box)
		}
	}
	h, b, note, err := p.ForOwner("sales@mail.example", plain(), body)
	if err != nil || Encrypted(h, b) || note != "off" {
		t.Fatalf("a mailbox without a key: encrypted=%v note=%q err=%v", Encrypted(h, b), note, err)
	}

	// Without OwnerKeys, the one owner key covers every forward, as in 1.x.
	one := &Policy{OwnerKey: protonKey, Now: func() time.Time { return now }}
	if h, b, _, err := one.ForOwner("anyone@mail.example", plain(), body); err != nil || !Encrypted(h, b) {
		t.Fatal("a single owner key no longer covers every forward")
	}
}
