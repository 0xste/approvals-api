// Package attest signs and verifies approval attestations: DSSE envelopes holding in-toto statements,
// signed with both Ed25519 and ML-DSA-65. See https://github.com/secure-systems-lab/dsse
package attest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
)

// PayloadType is the only payload type this service signs or accepts.
const PayloadType = "application/vnd.in-toto+json"

// The signature algorithms. An envelope needs a valid signature from each.
const (
	Ed25519 = "Ed25519"
	MLDSA65 = "ML-DSA-65"
)

// Envelope is a DSSE envelope. Byte fields are base64 in JSON.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signature over the envelope. KeyID is only a hint.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

// Signer signs with one key. It is an interface so that a KMS can replace a local key.
type Signer interface {
	Public() PublicKey
	Sign(message []byte) ([]byte, error)
}

// PublicKey is a published verification key.
type PublicKey struct {
	ID        string
	Algorithm string
	Bytes     []byte
}

func newPublicKey(algorithm string, raw []byte) PublicKey {
	sum := sha256.Sum256(raw)
	return PublicKey{ID: base64.RawURLEncoding.EncodeToString(sum[:]), Algorithm: algorithm, Bytes: raw}
}

func (k PublicKey) verify(message, sig []byte) bool {
	switch k.Algorithm {
	case Ed25519:
		return len(k.Bytes) == ed25519.PublicKeySize && ed25519.Verify(k.Bytes, message, sig)
	case MLDSA65:
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), k.Bytes)
		return err == nil && mldsa.Verify(pk, message, sig, nil) == nil
	}
	return false
}

type ed25519Signer struct{ key ed25519.PrivateKey }

// NewEd25519Signer returns a signer for the key derived from a 32 byte seed.
func NewEd25519Signer(seed []byte) (Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	return ed25519Signer{ed25519.NewKeyFromSeed(seed)}, nil
}

func (s ed25519Signer) Public() PublicKey {
	return newPublicKey(Ed25519, s.key.Public().(ed25519.PublicKey))
}

func (s ed25519Signer) Sign(message []byte) ([]byte, error) { return ed25519.Sign(s.key, message), nil }

type mldsaSigner struct{ key *mldsa.PrivateKey }

// NewMLDSASigner returns an ML-DSA-65 signer for the key derived from a 32 byte seed.
func NewMLDSASigner(seed []byte) (Signer, error) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("ml-dsa key: %w", err)
	}
	return mldsaSigner{key}, nil
}

func (s mldsaSigner) Public() PublicKey { return newPublicKey(MLDSA65, s.key.PublicKey().Bytes()) }

func (s mldsaSigner) Sign(message []byte) ([]byte, error) {
	return s.key.Sign(rand.Reader, message, &mldsa.Options{})
}

// pae is DSSE's pre-authentication encoding: what is actually signed.
func pae(payloadType string, payload []byte) []byte {
	b := []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " ")
	return append(b, payload...)
}

func sign(payload []byte, signers []Signer) (Envelope, error) {
	env := Envelope{PayloadType: PayloadType, Payload: payload}
	message := pae(PayloadType, payload)
	for _, s := range signers {
		sig, err := s.Sign(message)
		if err != nil {
			return Envelope{}, fmt.Errorf("signing with %s: %w", s.Public().Algorithm, err)
		}
		env.Signatures = append(env.Signatures, Signature{KeyID: s.Public().ID, Sig: sig})
	}
	return env, nil
}

// verify requires, for each algorithm, a signature that verifies under a published key of that
// algorithm. keys come from the service, never from the envelope.
func verify(env Envelope, keys []PublicKey) error {
	if env.PayloadType != PayloadType {
		return fmt.Errorf("payload type %q is not accepted", env.PayloadType)
	}
	// A real envelope has two signatures. The limit stops a crafted one buying unbounded work.
	if len(env.Signatures) > 4 {
		return errors.New("too many signatures")
	}
	message := pae(env.PayloadType, env.Payload)
	verified := map[string]bool{}
	for _, sig := range env.Signatures {
		for _, k := range keys {
			if k.ID == sig.KeyID && k.verify(message, sig.Sig) {
				verified[k.Algorithm] = true
			}
		}
	}
	for _, algorithm := range []string{Ed25519, MLDSA65} {
		if !verified[algorithm] {
			return fmt.Errorf("no valid %s signature", algorithm)
		}
	}
	return nil
}
