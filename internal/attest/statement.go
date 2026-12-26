package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The in-toto statement and predicate types.
const (
	StatementType   = "https://in-toto.io/Statement/v1"
	DecisionType    = "https://github.com/0xste/approvals-api/attestations/decision/v1"
	ApprovalType    = "https://github.com/0xste/approvals-api/attestations/approval/v1"
	digestAlgorithm = "sha256"
)

// Subject names a resource and the digest of its name.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// ResourceSubject returns the subject for a resource.
func ResourceSubject(resource string) Subject {
	sum := sha256.Sum256([]byte(resource))
	return Subject{Name: resource, Digest: map[string]string{digestAlgorithm: hex.EncodeToString(sum[:])}}
}

// Decision is one approver's signed answer.
type Decision struct {
	ApprovalID    string    `json:"approvalId"`
	Approver      string    `json:"approver"`
	Approve       bool      `json:"approve"`
	Roles         []string  `json:"roles"`
	DecidedAt     time.Time `json:"decidedAt"`
	PolicyVersion string    `json:"policyVersion"`
}

// Scope limits what an approval permits. A use must name one of the actions and give every parameter
// exactly the value listed, with no others.
type Scope struct {
	Actions    []string          `json:"actions"`
	Parameters map[string]string `json:"parameters,omitempty"`
}

// Approval is the signed result of a request.
type Approval struct {
	ApprovalID    string    `json:"approvalId"`
	Requester     string    `json:"requester"`
	Audience      string    `json:"audience"`
	Scope         Scope     `json:"scope"`
	NotBefore     time.Time `json:"notBefore"`
	ExpiresAt     time.Time `json:"expiresAt"`
	Approvers     []string  `json:"approvers"`
	PolicyVersion string    `json:"policyVersion"`
	// Decisions holds the digest of each decision envelope behind this approval.
	Decisions []string `json:"decisions"`
}

// Use is something a presenter wants to do on the strength of an approval. Presenter must be the
// authenticated caller, not a value they supplied.
type Use struct {
	Presenter  string
	Audience   string
	Resource   string
	Action     string
	Parameters map[string]string
	At         time.Time
}

type statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

func signStatement(subject Subject, predicateType string, predicate any, signers []Signer) (Envelope, error) {
	raw, err := json.Marshal(predicate)
	if err != nil {
		return Envelope{}, fmt.Errorf("encoding predicate: %w", err)
	}
	payload, err := json.Marshal(statement{StatementType, []Subject{subject}, predicateType, raw})
	if err != nil {
		return Envelope{}, fmt.Errorf("encoding statement: %w", err)
	}
	return sign(payload, signers)
}

// openStatement verifies the signatures before reading anything in the payload.
func openStatement(env Envelope, keys []PublicKey, predicateType string, predicate any) (Subject, error) {
	if err := verify(env, keys); err != nil {
		return Subject{}, err
	}
	var s statement
	if err := json.Unmarshal(env.Payload, &s); err != nil {
		return Subject{}, fmt.Errorf("decoding statement: %w", err)
	}
	if s.Type != StatementType || s.PredicateType != predicateType || len(s.Subject) != 1 {
		return Subject{}, fmt.Errorf("not a statement of type %s", predicateType)
	}
	if err := json.Unmarshal(s.Predicate, predicate); err != nil {
		return Subject{}, fmt.Errorf("decoding predicate: %w", err)
	}
	return s.Subject[0], nil
}

// SignDecision signs one approver's answer about resource.
func SignDecision(resource string, d Decision, signers ...Signer) (Envelope, error) {
	return signStatement(ResourceSubject(resource), DecisionType, d, signers)
}

// SignApproval signs the result of a request about resource.
func SignApproval(resource string, a Approval, signers ...Signer) (Envelope, error) {
	return signStatement(ResourceSubject(resource), ApprovalType, a, signers)
}

// OpenDecision returns the decision in env if its signatures verify.
func OpenDecision(env Envelope, keys []PublicKey) (Decision, Subject, error) {
	var d Decision
	subject, err := openStatement(env, keys, DecisionType, &d)
	return d, subject, err
}

// OpenApproval returns the approval in env if its signatures verify. It says nothing about whether the
// approval can be used: see Check.
func OpenApproval(env Envelope, keys []PublicKey) (Approval, error) {
	var a Approval
	_, err := openStatement(env, keys, ApprovalType, &a)
	return a, err
}

// Digest identifies an envelope's signed content.
func Digest(env Envelope) string {
	sum := sha256.Sum256(pae(env.PayloadType, env.Payload))
	return hex.EncodeToString(sum[:])
}

// Check verifies an approval, the decisions behind it, and that it covers use. It does not know about
// revocation or whether the decisions satisfy the policy: the service checks those.
func Check(approval Envelope, decisions []Envelope, keys []PublicKey, use Use) (Approval, error) {
	var a Approval
	subject, err := openStatement(approval, keys, ApprovalType, &a)
	if err != nil {
		return Approval{}, err
	}
	if err := checkDecisions(a, subject, decisions, keys); err != nil {
		return Approval{}, err
	}
	switch {
	case use.Presenter == "" || use.Presenter != a.Requester:
		return Approval{}, errors.New("presenter is not the requester")
	case use.Audience != a.Audience:
		return Approval{}, errors.New("wrong audience")
	case subject.Name != use.Resource || subject.Digest[digestAlgorithm] != ResourceSubject(use.Resource).Digest[digestAlgorithm]:
		return Approval{}, errors.New("resource is not covered")
	case !slices.Contains(a.Scope.Actions, use.Action):
		return Approval{}, errors.New("action is not covered")
	case !sameParameters(a.Scope.Parameters, use.Parameters):
		return Approval{}, errors.New("parameters are not covered")
	case use.At.Before(a.NotBefore) || !use.At.Before(a.ExpiresAt):
		return Approval{}, errors.New("outside the validity window")
	}
	return a, nil
}

// checkDecisions requires exactly the decisions the approval names, all approving this request.
func checkDecisions(a Approval, subject Subject, decisions []Envelope, keys []PublicKey) error {
	if len(a.Decisions) == 0 || len(decisions) != len(a.Decisions) {
		return errors.New("decisions do not match the approval")
	}
	remaining := slices.Clone(a.Decisions)
	for _, env := range decisions {
		i := slices.Index(remaining, Digest(env))
		if i < 0 {
			return errors.New("decisions do not match the approval")
		}
		remaining = slices.Delete(remaining, i, i+1)
		d, about, err := OpenDecision(env, keys)
		if err != nil {
			return fmt.Errorf("decision: %w", err)
		}
		if !d.Approve || d.ApprovalID != a.ApprovalID || d.PolicyVersion != a.PolicyVersion ||
			about.Name != subject.Name || !slices.Contains(a.Approvers, d.Approver) {
			return errors.New("decision does not support the approval")
		}
	}
	return nil
}

// sameParameters is maps.Equal that also requires each key to be present.
func sameParameters(want, got map[string]string) bool {
	if len(want) != len(got) {
		return false
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			return false
		}
	}
	return true
}
