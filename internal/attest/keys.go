package attest

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// seedSize is the seed length for both algorithms.
const seedSize = 32

// LoadSigners reads the signing keys from dir, creating any that do not exist. Private keys are
// readable by the owner only.
//
// shortcut: keys are files on the service's disk, move to a KMS before the service guards anything real.
func LoadSigners(dir string) ([]Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("key directory: %w", err)
	}
	var signers []Signer
	for _, k := range []struct {
		file string
		new  func([]byte) (Signer, error)
	}{{"ed25519.seed", NewEd25519Signer}, {"mldsa65.seed", NewMLDSASigner}} {
		seed, err := loadSeed(filepath.Join(dir, k.file))
		if err != nil {
			return nil, err
		}
		signer, err := k.new(seed)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k.file, err)
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

func loadSeed(path string) ([]byte, error) {
	seed, err := os.ReadFile(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return seed, err
	}
	seed = make([]byte, seedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	// O_EXCL: never overwrite a key that appeared in the meantime.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("creating key: %w", err)
	}
	_, err = f.Write(seed)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return nil, fmt.Errorf("writing key: %w", err)
	}
	return seed, nil
}

// JWK is a public key in JSON Web Key form (https://www.rfc-editor.org/rfc/rfc7517).
type JWK struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	Curve     string `json:"crv,omitempty"`
	X         string `json:"x,omitempty"`
	Pub       string `json:"pub,omitempty"`
}

// JWKOf describes a public key. ML-DSA uses the AKP key type (https://www.rfc-editor.org/rfc/rfc9964).
func JWKOf(k PublicKey) JWK {
	encoded := base64.RawURLEncoding.EncodeToString(k.Bytes)
	if k.Algorithm == Ed25519 {
		return JWK{KeyType: "OKP", KeyID: k.ID, Use: "sig", Algorithm: "EdDSA", Curve: Ed25519, X: encoded}
	}
	return JWK{KeyType: "AKP", KeyID: k.ID, Use: "sig", Algorithm: k.Algorithm, Pub: encoded}
}
