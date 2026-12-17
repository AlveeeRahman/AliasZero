package pipe

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/AlveeeRahman/AliasZero/internal/line"
)

// The policy file, served at https://aliaszero.<domain>/.well-known/aliaszero.txt.
// Like an MTA-STS policy (RFC 8461 section 3.2) it is plain text, one
// "key: value" per line:
//
//	version: AZ1
//	domain: example.net
//	line-key: <base64 of the 32 byte Ed25519 public key>
//	seal-key: 647a <base64 key> 2027-03-16T21:00:00Z <base64 signature>
//	pq-key: mldsa65 <base64 key> <base64 Ed25519 signature> <base64 ML-DSA signature>
//	seal-key-pq: <sealing key id> <base64 ML-DSA signature>
//	max_age: 86400
//
// pq-key and seal-key-pq were added in 2.1.0 (see pq.go). Older readers skip
// them.
//
// seal-key may appear twice, during a rotation. Each sealing key is signed by
// the Line key over the domain, the KEM number, the key and its expiry, so a
// sealing key is trusted exactly as far as the Line key that signed it.
const (
	PolicyVersion = "AZ1"
	PolicyPath    = "/.well-known/aliaszero.txt"
	MaxSealKeys   = 2
	// MaxPolicySize bounds what a fetch reads. A policy with two sealing
	// keys and the 2.1.0 ML-DSA lines is about 16 KB.
	MaxPolicySize = 64 << 10
	// DefaultMaxAge is how long others may cache the policy.
	DefaultMaxAge = 24 * time.Hour
)

// PolicyHost is the host name that serves a domain's policy file.
func PolicyHost(domain string) string { return "aliaszero." + domain }

// SignalName is the TXT record that says a domain publishes a policy.
func SignalName(domain string) string { return "_aliaszero." + domain }

// SignedKey is a sealing key and the Line key's signature over it.
type SignedKey struct {
	Key *SealPublic
	Sig []byte
	// PQSig is the ML-DSA signature over the same message, since 2.1.0.
	PQSig []byte
}

// Policy is a domain's published owner-pipe policy.
type Policy struct {
	Domain  string
	LineKey ed25519.PublicKey
	Seal    []SignedKey
	MaxAge  time.Duration
	// PQKey is the domain's ML-DSA key, nil for a policy from before 2.1.0.
	// When it is set, every sealing key and every sealed mail from the
	// domain must carry a good ML-DSA signature too.
	PQKey *mldsa.PublicKey
	// pqSigs are the two signatures over pqKeyMessage: Ed25519, ML-DSA.
	pqSigs [2][]byte
}

// sealKeyMessage is what the Line key signs for one sealing key.
func sealKeyMessage(domain string, k *SealPublic) []byte {
	return fmt.Appendf(nil, "aliaszero seal-key v1\n%s\n%04x\n%s\n%s\n",
		strings.ToLower(domain), k.KEM, base64.StdEncoding.EncodeToString(k.Raw), k.Expires.UTC().Format(time.RFC3339))
}

// NewPolicy signs the sealing keys with the Line key.
func NewPolicy(domain string, lineKey ed25519.PrivateKey, keys []*SealPublic, maxAge time.Duration) *Policy {
	p := &Policy{Domain: strings.ToLower(domain), LineKey: lineKey.Public().(ed25519.PublicKey), MaxAge: maxAge}
	pq, err := PQKey(lineKey)
	if err != nil {
		panic(err) // only for a Line key that is not a valid Ed25519 key
	}
	p.PQKey = pq.PublicKey()
	bind := pqKeyMessage(p.Domain, p.LineKey, p.PQKey)
	p.pqSigs = [2][]byte{ed25519.Sign(lineKey, bind), pqSign(pq, bind)}
	for _, k := range keys {
		m := sealKeyMessage(p.Domain, k)
		p.Seal = append(p.Seal, SignedKey{Key: k, Sig: ed25519.Sign(lineKey, m), PQSig: pqSign(pq, m)})
	}
	return p
}

// LinePin is the pin of the policy's Line key, the same value
// aliaszero line pin prints for that key.
func (p *Policy) LinePin() string { return PinOfKey(p.LineKey) }

// PinOfKey returns the Line pin of an Ed25519 public key.
func PinOfKey(k ed25519.PublicKey) string {
	spki, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return ""
	}
	return line.Pin(spki)
}

// Marshal writes the policy file.
func (p *Policy) Marshal() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "version: %s\n", PolicyVersion)
	fmt.Fprintf(&b, "domain: %s\n", p.Domain)
	fmt.Fprintf(&b, "line-key: %s\n", base64.StdEncoding.EncodeToString(p.LineKey))
	for _, s := range p.Seal {
		fmt.Fprintf(&b, "seal-key: %04x %s %s %s\n", s.Key.KEM, base64.StdEncoding.EncodeToString(s.Key.Raw),
			s.Key.Expires.UTC().Format(time.RFC3339), base64.StdEncoding.EncodeToString(s.Sig))
	}
	if p.PQKey != nil {
		fmt.Fprintf(&b, "pq-key: %s %s %s %s\n", pqName, base64.StdEncoding.EncodeToString(p.PQKey.Bytes()),
			base64.StdEncoding.EncodeToString(p.pqSigs[0]), base64.StdEncoding.EncodeToString(p.pqSigs[1]))
		for _, s := range p.Seal {
			fmt.Fprintf(&b, "seal-key-pq: %s %s\n", s.Key.ID(), base64.StdEncoding.EncodeToString(s.PQSig))
		}
	}
	fmt.Fprintf(&b, "max_age: %d\n", int64(p.MaxAge/time.Second))
	return b.Bytes()
}

// ParsePolicy reads a policy file. It checks the format and that every
// sealing key is signed by the policy's Line key, so a policy that parses has
// only keys its Line key vouches for. A sealing key with a bad signature
// makes the whole policy fail: it was changed, and nothing in it is used.
func ParsePolicy(data []byte) (*Policy, error) {
	if len(data) > MaxPolicySize {
		return nil, errors.New("pipe: policy file too large")
	}
	p := &Policy{}
	seen := map[string]bool{}
	sealPQ := map[string][]byte{}
	version := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		ln := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(ln) == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			return nil, fmt.Errorf("pipe: policy line %q: want key: value", ln)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if seen[k] && k != "seal-key" && k != "seal-key-pq" {
			return nil, fmt.Errorf("pipe: policy has %s twice", k)
		}
		seen[k] = true
		switch k {
		case "version":
			version = v
		case "domain":
			p.Domain = strings.ToLower(v)
		case "line-key":
			raw, err := base64.StdEncoding.DecodeString(v)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return nil, errors.New("pipe: policy line-key must be a base64 Ed25519 public key")
			}
			p.LineKey = ed25519.PublicKey(raw)
		case "seal-key":
			f := strings.Fields(v)
			if len(f) != 4 {
				return nil, errors.New("pipe: policy seal-key must be: KEM key expiry signature")
			}
			kem, err := strconv.ParseUint(f[0], 16, 16)
			if err != nil {
				return nil, fmt.Errorf("pipe: policy seal-key KEM %q", f[0])
			}
			raw, err := base64.StdEncoding.DecodeString(f[1])
			if err != nil {
				return nil, errors.New("pipe: policy seal-key is not base64")
			}
			exp, err := time.Parse(time.RFC3339, f[2])
			if err != nil {
				return nil, fmt.Errorf("pipe: policy seal-key expiry: %w", err)
			}
			sig, err := base64.StdEncoding.DecodeString(f[3])
			if err != nil || len(sig) != ed25519.SignatureSize {
				return nil, errors.New("pipe: policy seal-key signature is not a base64 Ed25519 signature")
			}
			key, err := ParseSealPublic(uint16(kem), raw, exp)
			if err != nil {
				return nil, err
			}
			p.Seal = append(p.Seal, SignedKey{Key: key, Sig: sig})
		case "pq-key":
			f := strings.Fields(v)
			if len(f) != 4 || f[0] != pqName {
				return nil, errors.New("pipe: policy pq-key must be: mldsa65 key ed25519-signature mldsa-signature")
			}
			var raw [3][]byte
			for i := range raw {
				b, err := base64.StdEncoding.DecodeString(f[i+1])
				if err != nil {
					return nil, errors.New("pipe: policy pq-key is not base64")
				}
				raw[i] = b
			}
			pk, err := mldsa.NewPublicKey(PQParams(), raw[0])
			if err != nil {
				return nil, errors.New("pipe: policy pq-key is not an ML-DSA-65 public key")
			}
			p.PQKey, p.pqSigs = pk, [2][]byte{raw[1], raw[2]}
		case "seal-key-pq":
			f := strings.Fields(v)
			if len(f) != 2 {
				return nil, errors.New("pipe: policy seal-key-pq must be: key-id signature")
			}
			sig, err := base64.StdEncoding.DecodeString(f[1])
			if err != nil {
				return nil, errors.New("pipe: policy seal-key-pq signature is not base64")
			}
			if _, dup := sealPQ[f[0]]; dup {
				return nil, fmt.Errorf("pipe: policy has seal-key-pq for %s twice", f[0])
			}
			sealPQ[f[0]] = sig
		case "max_age":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 || n > 31557600 {
				return nil, errors.New("pipe: policy max_age must be seconds between 0 and 31557600")
			}
			p.MaxAge = time.Duration(n) * time.Second
		default:
			// Unknown keys are ignored, as RFC 8461 does, so a later version
			// can add one without breaking older readers.
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	switch {
	case version != PolicyVersion:
		return nil, fmt.Errorf("pipe: policy version %q, want %s", version, PolicyVersion)
	case p.Domain == "":
		return nil, errors.New("pipe: policy has no domain")
	case p.LineKey == nil:
		return nil, errors.New("pipe: policy has no line-key")
	case len(p.Seal) > MaxSealKeys:
		return nil, fmt.Errorf("pipe: policy has more than %d seal-key lines", MaxSealKeys)
	}
	if p.PQKey != nil {
		bind := pqKeyMessage(p.Domain, p.LineKey, p.PQKey)
		if len(p.pqSigs[0]) != ed25519.SignatureSize || !ed25519.Verify(p.LineKey, bind, p.pqSigs[0]) || !pqVerify(p.PQKey, bind, p.pqSigs[1]) {
			return nil, errors.New("pipe: policy pq-key is not signed by both the line-key and itself")
		}
	} else if len(sealPQ) > 0 {
		return nil, errors.New("pipe: policy has seal-key-pq lines but no pq-key")
	}
	for i, s := range p.Seal {
		m := sealKeyMessage(p.Domain, s.Key)
		if !ed25519.Verify(p.LineKey, m, s.Sig) {
			return nil, fmt.Errorf("pipe: sealing key %s is not signed by the policy's line-key", s.Key.ID())
		}
		if p.PQKey != nil {
			if !pqVerify(p.PQKey, m, sealPQ[s.Key.ID()]) {
				return nil, fmt.Errorf("pipe: sealing key %s has no good ML-DSA signature from the policy's pq-key", s.Key.ID())
			}
			p.Seal[i].PQSig = sealPQ[s.Key.ID()]
		}
	}
	return p, nil
}

// SealKeyAt is the key a sender uses at time now: the one that expires last
// among those not yet expired, or nil.
func (p *Policy) SealKeyAt(now time.Time) *SealPublic {
	var best *SealPublic
	for _, s := range p.Seal {
		if now.Before(s.Key.Expires) && (best == nil || s.Key.Expires.After(best.Expires)) {
			best = s.Key
		}
	}
	return best
}

// Signal is the TXT record value for a policy. The id changes whenever the
// policy does, so a sender with a cached copy knows to fetch it again, the
// way RFC 8461 section 3.1 uses its id.
func Signal(policy []byte) string {
	return "v=" + PolicyVersion + "; id=" + policyID(policy)
}

func policyID(policy []byte) string {
	sum := sha256Sum(policy)
	return base64.RawURLEncoding.EncodeToString(sum[:9])
}

// ParseSignal returns the id in a TXT value, and false when the value is not
// an owner-pipe record.
func ParseSignal(txt string) (string, bool) {
	fields := strings.Split(txt, ";")
	if strings.TrimSpace(fields[0]) != "v="+PolicyVersion {
		return "", false
	}
	for _, f := range fields[1:] {
		if id, ok := strings.CutPrefix(strings.TrimSpace(f), "id="); ok && id != "" {
			return id, true
		}
	}
	return "", false
}
