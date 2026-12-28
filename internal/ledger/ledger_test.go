package ledger

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/0xste/approvals-api/internal/attest"
)

func open(t *testing.T, path string) (*Ledger, []attest.Signer) {
	t.Helper()
	signers, err := attest.LoadSigners(filepath.Join(filepath.Dir(path), "keys"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := Open(context.Background(), path, "example.test/log", signers)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, signers
}

// head opens a checkpoint with the published Ed25519 key, as a client would.
func head(t *testing.T, l *Ledger, signers []attest.Signer) (int64, tlog.Hash) {
	t.Helper()
	signed, _, err := l.Checkpoint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	vkey, err := note.NewEd25519VerifierKey("example.test/log", signers[0].Public().Bytes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	n, err := note.Open(signed, note.VerifierList(verifier))
	if err != nil {
		t.Fatalf("note.Open() error = %v", err)
	}
	if got := len(n.UnverifiedSigs); got != 1 {
		t.Errorf("other signatures = %d, want the ML-DSA one", got)
	}
	lines := strings.Split(n.Text, "\n")
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		t.Fatal(err)
	}
	return size, tlog.Hash(root)
}

func TestLogProofs(t *testing.T) {
	ctx := context.Background()
	l, signers := open(t, filepath.Join(t.TempDir(), "db"))
	var oldSize int64
	var oldRoot tlog.Hash
	for i := range 10 {
		id := fmt.Sprint(i)
		if _, err := l.Create(ctx, id, Change{Data: []byte(id), Entries: [][]byte{[]byte("entry " + id)}}); err != nil {
			t.Fatalf("Create(%s) error = %v", id, err)
		}
		if i == 3 {
			oldSize, oldRoot = head(t, l, signers)
		}
	}
	size, root := head(t, l, signers)
	for i := range size {
		proof, err := l.InclusionProof(ctx, size, i)
		if err != nil {
			t.Fatal(err)
		}
		if err := tlog.CheckRecord(proof, size, root, i, tlog.RecordHash([]byte(fmt.Sprintf("entry %d", i)))); err != nil {
			t.Errorf("entry %d: %v", i, err)
		}
	}
	proof, err := l.ConsistencyProof(ctx, oldSize, size)
	if err != nil {
		t.Fatal(err)
	}
	if err := tlog.CheckTree(proof, size, root, oldSize, oldRoot); err != nil {
		t.Errorf("CheckTree() = %v", err)
	}
	for _, bad := range [][2]int64{{0, 1}, {5, 4}, {1, size + 1}} {
		if _, err := l.ConsistencyProof(ctx, bad[0], bad[1]); !errors.Is(err, ErrRange) {
			t.Errorf("ConsistencyProof(%v) = %v, want ErrRange", bad, err)
		}
	}
}

func TestFailedUpdateChangesNothing(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	l, signers := open(t, path)
	if _, err := l.Create(ctx, "a", Change{Data: []byte("one"), Entries: [][]byte{[]byte("e")}}); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := l.Update(ctx, "a", func([]byte, int64) (Change, error) { return Change{Data: []byte("two")}, boom })
	if !errors.Is(err, boom) {
		t.Errorf("Update() = %v, want boom", err)
	}
	if _, err := l.Create(ctx, "a", Change{Data: []byte("again"), Entries: [][]byte{[]byte("e2")}}); err == nil {
		t.Error("Create() of an existing id succeeded")
	}
	if err := l.Update(ctx, "missing", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("Update(missing) = %v, want ErrNotFound", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, _ := open(t, path)
	data, err := reopened.Get(ctx, "a")
	if size, _ := head(t, reopened, signers); string(data) != "one" || size != 1 || err != nil {
		t.Errorf("after reopening: data %q, size %d, err %v; want one, 1, nil", data, size, err)
	}
}
