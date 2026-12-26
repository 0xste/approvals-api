package ledger

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"golang.org/x/mod/sumdb/note"

	"github.com/0xste/approvals-api/internal/attest"
)

// signer adapts an attest.Signer to sign a note (https://github.com/C2SP/C2SP/blob/main/signed-note.md).
type signer struct {
	attest.Signer
	name string
	hash uint32
}

func (s signer) Name() string    { return s.name }
func (s signer) KeyHash() uint32 { return s.hash }

func noteSigner(name string, s attest.Signer) (note.Signer, error) {
	hash, err := keyHash(name, s.Public())
	return signer{s, name, hash}, err
}

// keyHash is the note key id. ML-DSA-65 has no registered note signature type, so it uses the 0xff
// type that the specification leaves for others.
func keyHash(name string, k attest.PublicKey) (uint32, error) {
	if k.Algorithm == attest.Ed25519 {
		vkey, err := note.NewEd25519VerifierKey(name, k.Bytes)
		if err != nil {
			return 0, fmt.Errorf("note key: %w", err)
		}
		v, err := note.NewVerifier(vkey)
		if err != nil {
			return 0, fmt.Errorf("note key: %w", err)
		}
		return v.KeyHash(), nil
	}
	sum := sha256.Sum256(append([]byte(name+"\n\xff"+k.Algorithm), k.Bytes...))
	return binary.BigEndian.Uint32(sum[:4]), nil
}
