package pgp

import (
	"context"
	"encoding/base64"
	"errors"
	"net/textproto"
	"strings"
	"time"
)

// ErrRefusePlain means an owner's reply arrived encrypted, the customer has
// no key, and the settings say not to send it as plain mail.
var ErrRefusePlain = errors.New("the customer has no OpenPGP key, and encrypted replies are not sent as plain mail")

// CustomerKeys keeps public keys that customers sent in Autocrypt headers.
// The store seals them at rest.
type CustomerKeys interface {
	PutKey(ctx context.Context, addr, source, armored string) error
	Key(ctx context.Context, addr string) (source, armored string, updated time.Time, err error)
}

// Sources of a stored customer key. A key from a header that says
// prefer-encrypt=mutual is used for every reply. Another one is used only
// when the owner's reply arrived encrypted, because then the owner asked
// for encryption.
const (
	SourceAutocrypt       = "autocrypt"
	SourceAutocryptMutual = "autocrypt-mutual"
)

// Policy says what to encrypt. Forwards to a mailbox are encrypted to that
// mailbox's key in OwnerKeys. With OwnerKeys nil, every forward is encrypted
// to OwnerKey, and a nil OwnerKey leaves forwards plain. A nil
// WKD and Relay leave replies plain. It satisfies relay.Encryption.
type Policy struct {
	OwnerKey *Key
	// OwnerKeys maps each mailbox that gets forwards to its key. A mailbox
	// missing from it gets plain forwards, never another mailbox's key,
	// which it could not open.
	OwnerKeys map[string]*Key
	WKD       *WKD
	// Relay is the relay's own key. With it set, mail encrypted to the
	// relay is opened, Autocrypt headers go on relayed mail, and replies to
	// customers are signed.
	Relay *RelayKey
	// Keys keeps customers' Autocrypt keys. Nil turns Autocrypt learning
	// off.
	Keys CustomerKeys
	// RefusePlain refuses an encrypted reply when the customer has no key,
	// instead of sending it as plain mail.
	RefusePlain bool
	Now         func() time.Time
}

func (p *Policy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// ForOwner encrypts a forward to the key of the mailbox it goes to.
func (p *Policy) ForOwner(to string, h textproto.MIMEHeader, body []byte) (textproto.MIMEHeader, []byte, string, error) {
	var k *Key
	if p != nil {
		k = p.OwnerKey
		if p.OwnerKeys != nil {
			k = p.OwnerKeys[strings.ToLower(to)]
		}
	}
	switch {
	case k == nil:
		return h, body, "off", nil
	case Encrypted(h, body):
		return h, body, "already encrypted by the sender", nil
	}
	nh, nb, err := Encrypt(k, h, body, p.now())
	if err != nil {
		return h, body, "not encrypted, " + err.Error(), err
	}
	return nh, nb, "encrypted to " + k.Fingerprint(), nil
}

// ForCustomer encrypts a reply sent as from to the customer's key: the one
// the customer's Web Key Directory publishes, or else one the customer sent
// in an Autocrypt header. wanted says the owner's reply arrived encrypted.
// With the relay key, the reply is also signed as from.
func (p *Policy) ForCustomer(ctx context.Context, from, to string, h textproto.MIMEHeader, body []byte, wanted bool) (textproto.MIMEHeader, []byte, string, error) {
	switch {
	case p == nil || (p.WKD == nil && p.Relay == nil):
		return h, body, "off", nil
	case Encrypted(h, body):
		return h, body, "already encrypted by the owner", nil
	}
	now := p.now()
	key, source, lookupErr := p.customerKey(ctx, to, wanted, now)
	if key == nil {
		if wanted && p.RefusePlain {
			return h, body, "refused, no key for the customer", ErrRefusePlain
		}
		if lookupErr != nil {
			return h, body, "key lookup failed, sent plain", lookupErr
		}
		return h, body, "no key published", nil
	}
	var (
		nh  textproto.MIMEHeader
		nb  []byte
		err error
	)
	if p.Relay != nil {
		nh, nb, err = p.Relay.EncryptSigned(key, from, h, body, now)
	} else {
		nh, nb, err = Encrypt(key, h, body, now)
	}
	if err != nil {
		if wanted && p.RefusePlain {
			return h, body, "refused, " + err.Error(), ErrRefusePlain
		}
		return h, body, "not encrypted, " + err.Error(), err
	}
	return nh, nb, "encrypted to " + key.Fingerprint() + " from " + source, nil
}

// customerKey finds a key for addr, in the Web Key Directory first.
func (p *Policy) customerKey(ctx context.Context, addr string, wanted bool, now time.Time) (*Key, string, error) {
	var lookupErr error
	if p.WKD != nil {
		key, err := p.WKD.Lookup(ctx, addr)
		if err == nil {
			return key, "WKD", nil
		}
		if !errors.Is(err, ErrNoKey) {
			lookupErr = err
		}
	}
	if p.Keys != nil {
		source, armored, _, err := p.Keys.Key(ctx, addr)
		if err == nil && (source == SourceAutocryptMutual || (wanted && source == SourceAutocrypt)) {
			if key, err := ParseKey([]byte(armored), now); err == nil {
				return key, "Autocrypt", nil
			}
		}
	}
	return nil, "", lookupErr
}

// Autocrypt is the Autocrypt header value for mail sent as addr, or "" when
// the relay has no key of its own.
func (p *Policy) Autocrypt(addr string) string {
	if p == nil || p.Relay == nil {
		return ""
	}
	v, err := p.Relay.Autocrypt(addr)
	if err != nil {
		return ""
	}
	return v
}

// Learn keeps the key in a customer's Autocrypt header, so a later reply
// can be encrypted to it. It follows Autocrypt Level 1: exactly one header,
// whose addr is the From address, and only known attributes. It returns a
// note for the log, or "" when there was nothing to learn.
func (p *Policy) Learn(ctx context.Context, from string, h textproto.MIMEHeader) string {
	if p == nil || p.Keys == nil {
		return ""
	}
	vals := h.Values("Autocrypt")
	switch len(vals) {
	case 0:
		return ""
	case 1:
	default:
		return "more than one Autocrypt header, ignored"
	}
	attrs, ok := parseAutocrypt(vals[0])
	if !ok || !strings.EqualFold(attrs["addr"], from) {
		return "Autocrypt header not valid for the sender, ignored"
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(attrs["keydata"]), ""))
	if err != nil {
		return "Autocrypt key data not readable, ignored"
	}
	key, err := ParseKey(data, p.now())
	if err != nil {
		return "Autocrypt key not usable, ignored: " + err.Error()
	}
	armored, err := key.k.Armor()
	if err != nil {
		return "Autocrypt key not stored: " + err.Error()
	}
	source := SourceAutocrypt
	if attrs["prefer-encrypt"] == "mutual" {
		source = SourceAutocryptMutual
	}
	if err := p.Keys.PutKey(ctx, from, source, armored); err != nil {
		return "Autocrypt key not stored: " + err.Error()
	}
	return "Autocrypt key kept (" + source + ")"
}

// parseAutocrypt reads the attributes of an Autocrypt header. An unknown
// attribute that does not start with an underscore makes the header
// invalid, as Autocrypt Level 1 says.
func parseAutocrypt(v string) (map[string]string, bool) {
	attrs := map[string]string{}
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			return nil, false
		}
		k = strings.ToLower(strings.TrimSpace(k))
		switch {
		case k == "addr" || k == "prefer-encrypt" || k == "keydata":
			attrs[k] = strings.TrimSpace(val)
		case strings.HasPrefix(k, "_"):
		default:
			return nil, false
		}
	}
	return attrs, attrs["addr"] != "" && attrs["keydata"] != ""
}
