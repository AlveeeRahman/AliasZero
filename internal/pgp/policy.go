package pgp

import (
	"context"
	"errors"
	"net/textproto"
	"time"
)

// Policy says what to encrypt. A nil OwnerKey leaves forwards plain, a nil
// WKD leaves replies plain. It satisfies relay.Encryption.
type Policy struct {
	OwnerKey *Key
	WKD      *WKD
	Now      func() time.Time
}

func (p *Policy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// ForOwner encrypts a forward to the owner's key.
func (p *Policy) ForOwner(h textproto.MIMEHeader, body []byte) (textproto.MIMEHeader, []byte, string, error) {
	switch {
	case p == nil || p.OwnerKey == nil:
		return h, body, "off", nil
	case Encrypted(h, body):
		return h, body, "already encrypted by the sender", nil
	}
	nh, nb, err := Encrypt(p.OwnerKey, h, body, p.now())
	if err != nil {
		return h, body, "not encrypted, " + err.Error(), err
	}
	return nh, nb, "encrypted to " + p.OwnerKey.Fingerprint(), nil
}

// ForCustomer encrypts a reply to the key the customer publishes, if any.
func (p *Policy) ForCustomer(ctx context.Context, addr string, h textproto.MIMEHeader, body []byte) (textproto.MIMEHeader, []byte, string, error) {
	switch {
	case p == nil || p.WKD == nil:
		return h, body, "off", nil
	case Encrypted(h, body):
		return h, body, "already encrypted by the owner", nil
	}
	key, err := p.WKD.Lookup(ctx, addr)
	if errors.Is(err, ErrNoKey) {
		return h, body, "no key published", nil
	}
	if err != nil {
		return h, body, "key lookup failed, sent plain", err
	}
	nh, nb, err := Encrypt(key, h, body, p.now())
	if err != nil {
		return h, body, "not encrypted, " + err.Error(), err
	}
	return nh, nb, "encrypted to " + key.Fingerprint(), nil
}
