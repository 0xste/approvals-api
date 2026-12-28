package attest

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

var now = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

func signers(t *testing.T) ([]Signer, []PublicKey) {
	t.Helper()
	s, err := LoadSigners(t.TempDir())
	if err != nil {
		t.Fatalf("LoadSigners() error = %v", err)
	}
	return s, []PublicKey{s[0].Public(), s[1].Public()}
}

type signed struct {
	approval  Envelope
	decisions []Envelope
}

func approved(t *testing.T, s []Signer, approve bool) signed {
	t.Helper()
	decision, err := SignDecision("db/orders", Decision{ApprovalID: "a1", Approver: "alice", Approve: approve, PolicyVersion: "1"}, s...)
	if err != nil {
		t.Fatalf("SignDecision() error = %v", err)
	}
	approval, err := SignApproval("db/orders", Approval{
		ApprovalID: "a1", Requester: "sam", Audience: "deployer",
		Scope:     Scope{Actions: []string{"restore"}, Parameters: map[string]string{"env": "prod"}},
		NotBefore: now, ExpiresAt: now.Add(time.Hour), Approvers: []string{"alice"}, PolicyVersion: "1",
		Decisions: []string{Digest(decision)},
	}, s...)
	if err != nil {
		t.Fatalf("SignApproval() error = %v", err)
	}
	return signed{approval, []Envelope{decision}}
}

func use() Use {
	return Use{Presenter: "sam", Audience: "deployer", Resource: "db/orders", Action: "restore",
		Parameters: map[string]string{"env": "prod"}, At: now.Add(time.Minute)}
}

func TestCheck(t *testing.T) {
	s, keys := signers(t)
	other, _ := signers(t)
	good := approved(t, s, true)

	tests := []struct {
		name   string
		change func(*signed, *Use)
		wantOK bool
	}{
		{name: "covered", change: func(*signed, *Use) {}, wantOK: true},
		{name: "used again", change: func(_ *signed, u *Use) { u.At = now.Add(59 * time.Minute) }, wantOK: true},
		{name: "not the requester", change: func(_ *signed, u *Use) { u.Presenter = "eve" }},
		{name: "another audience", change: func(_ *signed, u *Use) { u.Audience = "other" }},
		{name: "another resource", change: func(_ *signed, u *Use) { u.Resource = "db/users" }},
		{name: "another action", change: func(_ *signed, u *Use) { u.Action = "drop" }},
		{name: "changed parameter", change: func(_ *signed, u *Use) { u.Parameters = map[string]string{"env": "dev"} }},
		{name: "extra parameter", change: func(_ *signed, u *Use) { u.Parameters = maps.Clone(u.Parameters); u.Parameters["force"] = "true" }},
		{name: "renamed parameter", change: func(_ *signed, u *Use) { u.Parameters = map[string]string{"x": ""} }},
		{name: "too early", change: func(_ *signed, u *Use) { u.At = now.Add(-time.Second) }},
		{name: "expired", change: func(_ *signed, u *Use) { u.At = now.Add(time.Hour) }},
		{name: "tampered payload", change: func(e *signed, _ *Use) {
			e.approval.Payload = append(slices.Clone(e.approval.Payload), ' ')
		}},
		{name: "one signature only", change: func(e *signed, _ *Use) { e.approval.Signatures = e.approval.Signatures[:1] }},
		{name: "same algorithm twice", change: func(e *signed, _ *Use) {
			e.approval.Signatures = []Signature{e.approval.Signatures[0], e.approval.Signatures[0]}
		}},
		{name: "signed by other keys", change: func(e *signed, _ *Use) { *e = approved(t, other, true) }},
		{name: "another payload type", change: func(e *signed, _ *Use) { e.approval.PayloadType = "text/plain" }},
		{name: "decision missing", change: func(e *signed, _ *Use) { e.decisions = nil }},
		{name: "decision swapped", change: func(e *signed, _ *Use) { e.decisions = approved(t, s, false).decisions }},
		{name: "rejection behind approval", change: func(e *signed, _ *Use) { *e = approved(t, s, false) }},
		{name: "decision as approval", change: func(e *signed, _ *Use) { e.approval = e.decisions[0] }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := signed{good.approval, slices.Clone(good.decisions)}
			u := use()
			tt.change(&env, &u)
			_, err := Check(env.approval, env.decisions, keys, u)
			if (err == nil) != tt.wantOK {
				t.Errorf("Check() error = %v, want ok %t", err, tt.wantOK)
			}
		})
	}
}

func TestEnvelopeSurvivesJSON(t *testing.T) {
	s, keys := signers(t)
	e := approved(t, s, true)
	raw, err := json.Marshal(e.approval)
	if err != nil {
		t.Fatal(err)
	}
	var back Envelope
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(back, e.decisions, keys, use()); err != nil {
		t.Errorf("Check() after JSON = %v", err)
	}
}

func TestPAE(t *testing.T) {
	// The example from the DSSE specification.
	got := string(pae("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Errorf("pae() = %q, want %q", got, want)
	}
}

func TestLoadSigners(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadSigners(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadSigners(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if got, want := second[i].Public().ID, first[i].Public().ID; got != want {
			t.Errorf("key %d changed on reload: %s != %s", i, got, want)
		}
	}
	info, err := os.Stat(filepath.Join(dir, "mldsa65.seed"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("key file mode = %o, want 600", got)
	}
}
