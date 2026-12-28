// Package ledger stores approvals in SQLite together with an append-only Merkle tree log of everything
// that happened to them (https://www.rfc-editor.org/rfc/rfc9162). A record and its log entries are
// written in one transaction.
package ledger

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
	_ "modernc.org/sqlite" // pure Go driver, so the binary stays static

	"github.com/0xste/approvals-api/internal/attest"
)

// ErrNotFound means there is no record with that id.
var ErrNotFound = errors.New("not found")

const schema = `
CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS entries (idx INTEGER PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS hashes (idx INTEGER PRIMARY KEY, hash BLOB NOT NULL);`

// Ledger is the store and its log.
type Ledger struct {
	db      *sql.DB
	origin  string
	signers []note.Signer
}

// Open opens or creates the database at path. origin names the log in its checkpoints, which are signed
// with every signer.
func Open(ctx context.Context, path, origin string, signers []attest.Signer) (*Ledger, error) {
	db, err := sql.Open("sqlite", "file:"+path+
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	// shortcut: one connection serialises every request, add a read pool if reads become slow.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, errors.Join(fmt.Errorf("opening ledger: %w", err), db.Close())
	}
	l := &Ledger{db: db, origin: origin}
	for _, s := range signers {
		ns, err := noteSigner(origin, s)
		if err != nil {
			return nil, errors.Join(err, db.Close())
		}
		l.signers = append(l.signers, ns)
	}
	return l, nil
}

// Close closes the database.
func (l *Ledger) Close() error { return l.db.Close() }

// Change is what a write does: the record's new content and the entries to log.
type Change struct {
	Data    []byte
	Entries [][]byte
}

// Create stores a new record. It returns the log index of each entry.
func (l *Ledger) Create(ctx context.Context, id string, c Change) ([]int64, error) {
	return l.write(ctx, func(tx *sql.Tx) (Change, error) {
		_, err := tx.ExecContext(ctx, `INSERT INTO records (id, data) VALUES (?, x'')`, id)
		return c, err
	}, id)
}

// Update changes a record. change sees the current content and the log index the first new entry will
// get, and nothing else can write until it returns.
func (l *Ledger) Update(ctx context.Context, id string, change func(data []byte, next int64) (Change, error)) error {
	_, err := l.write(ctx, func(tx *sql.Tx) (Change, error) {
		data, err := get(ctx, tx, id)
		if err != nil {
			return Change{}, err
		}
		next, err := size(ctx, tx)
		if err != nil {
			return Change{}, err
		}
		return change(data, next)
	}, id)
	return err
}

func (l *Ledger) write(ctx context.Context, prepare func(*sql.Tx) (Change, error), id string) (indexes []int64, err error) {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		// Only wrap when the rollback fails too: callers' error types must survive.
		if err != nil {
			if rollbackErr := tx.Rollback(); rollbackErr != nil {
				err = errors.Join(err, rollbackErr)
			}
		}
	}()
	c, err := prepare(tx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE records SET data = ? WHERE id = ?`, c.Data, id); err != nil {
		return nil, err
	}
	for _, entry := range c.Entries {
		n, err := appendEntry(ctx, tx, entry)
		if err != nil {
			return nil, fmt.Errorf("logging: %w", err)
		}
		indexes = append(indexes, n)
	}
	return indexes, tx.Commit()
}

// Get returns a record's content.
func (l *Ledger) Get(ctx context.Context, id string) ([]byte, error) { return get(ctx, l.db, id) }

// Row is one record and its position, for paging.
type Row struct {
	Position int64
	Data     []byte
}

// List returns up to limit records created after position, oldest first.
func (l *Ledger) List(ctx context.Context, position int64, limit int) (out []Row, err error) {
	rows, err := l.db.QueryContext(ctx, `SELECT rowid, data FROM records WHERE rowid > ? ORDER BY rowid LIMIT ?`, position, limit)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.Position, &r.Data); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func get(ctx context.Context, q querier, id string) (data []byte, err error) {
	err = q.QueryRowContext(ctx, `SELECT data FROM records WHERE id = ?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return data, err
}

func size(ctx context.Context, q querier) (n int64, err error) {
	err = q.QueryRowContext(ctx, `SELECT count(*) FROM entries`).Scan(&n)
	return n, err
}

func hashReader(ctx context.Context, q querier) tlog.HashReader {
	return tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(indexes))
		for i, index := range indexes {
			var h []byte
			if err := q.QueryRowContext(ctx, `SELECT hash FROM hashes WHERE idx = ?`, index).Scan(&h); err != nil {
				return nil, fmt.Errorf("hash %d: %w", index, err)
			}
			copy(out[i][:], h)
		}
		return out, nil
	})
}

func appendEntry(ctx context.Context, tx *sql.Tx, entry []byte) (int64, error) {
	n, err := size(ctx, tx)
	if err != nil {
		return 0, err
	}
	hashes, err := tlog.StoredHashes(n, entry, hashReader(ctx, tx))
	if err != nil {
		return 0, err
	}
	for i, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO hashes (idx, hash) VALUES (?, ?)`,
			tlog.StoredHashIndex(0, n)+int64(i), h[:]); err != nil {
			return 0, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO entries (idx, data) VALUES (?, ?)`, n, entry)
	return n, err
}

// Checkpoint returns a signed note committing to the whole log, in the C2SP tlog-checkpoint format
// (https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md), and the tree size it covers.
func (l *Ledger) Checkpoint(ctx context.Context) ([]byte, int64, error) {
	n, err := size(ctx, l.db)
	if err != nil {
		return nil, 0, err
	}
	// The hash of an empty tree is the hash of nothing.
	root := tlog.Hash(sha256.Sum256(nil))
	if n > 0 {
		if root, err = tlog.TreeHash(n, hashReader(ctx, l.db)); err != nil {
			return nil, 0, err
		}
	}
	text := fmt.Sprintf("%s\n%d\n%s\n", l.origin, n, base64.StdEncoding.EncodeToString(root[:]))
	signed, err := note.Sign(&note.Note{Text: text}, l.signers...)
	return signed, n, err
}

// InclusionProof proves that entry index is in the tree of the given size.
func (l *Ledger) InclusionProof(ctx context.Context, treeSize, index int64) ([]tlog.Hash, error) {
	if err := l.checkRange(ctx, index+1, treeSize); err != nil {
		return nil, err
	}
	return tlog.ProveRecord(treeSize, index, hashReader(ctx, l.db))
}

// ConsistencyProof proves that the tree of size newSize only appends to the tree of size oldSize.
func (l *Ledger) ConsistencyProof(ctx context.Context, oldSize, newSize int64) ([]tlog.Hash, error) {
	if err := l.checkRange(ctx, oldSize, newSize); err != nil {
		return nil, err
	}
	return tlog.ProveTree(newSize, oldSize, hashReader(ctx, l.db))
}

// ErrRange means a proof was asked for outside the log.
var ErrRange = errors.New("outside the log")

func (l *Ledger) checkRange(ctx context.Context, low, high int64) error {
	n, err := size(ctx, l.db)
	if err != nil {
		return err
	}
	if low < 1 || low > high || high > n {
		return ErrRange
	}
	return nil
}
