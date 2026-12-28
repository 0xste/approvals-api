// Package approvals implements the approvals.v1 API.
package approvals

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/0xste/approvals-api/internal/attest"
	"github.com/0xste/approvals-api/internal/ledger"
	"github.com/0xste/approvals-api/internal/policy"
	proto "github.com/0xste/approvals-api/proto/gen/approvals/v1"
)

// Limits on what a request may carry.
const (
	maxName          = 512
	maxActions       = 20
	maxParameters    = 50
	maxJustification = 2000
	maxPage          = 100
)

// Service implements proto.ApprovalServiceServer.
type Service struct {
	proto.UnimplementedApprovalServiceServer
	ledger      *ledger.Ledger
	signers     []attest.Signer
	keys        []attest.PublicKey
	policies    []Policy
	maxLifetime time.Duration
	now         func() time.Time
}

// New returns the service. No approval is valid for longer than maxLifetime.
func New(l *ledger.Ledger, signers []attest.Signer, policies []Policy, maxLifetime time.Duration) (*Service, error) {
	if maxLifetime <= 0 {
		return nil, errors.New("the maximum lifetime must be positive")
	}
	s := &Service{ledger: l, signers: signers, policies: policies, maxLifetime: maxLifetime, now: time.Now}
	for _, signer := range signers {
		s.keys = append(s.keys, signer.Public())
	}
	return s, nil
}

// record is what is stored for an approval. Its status is as last written: see status.
type record struct {
	ID            string
	Requester     string
	Audience      string
	Resource      string
	Actions       []string
	Parameters    map[string]string
	Justification string
	Lifetime      time.Duration
	PolicyName    string
	Policy        policy.Policy // as it was when the request was made
	Status        proto.Status
	CreatedAt     time.Time
	ExpiresAt     time.Time
	Decisions     []decision
	Approval      *attest.Envelope
	// Where the approval is in the log, and the bytes logged.
	LogIndex int64
	LogEntry []byte
}

type decision struct {
	Approver  string
	Approve   bool
	Roles     []string
	DecidedAt time.Time
	Envelope  attest.Envelope
}

func (r record) status(now time.Time) proto.Status {
	if (r.Status == proto.Status_STATUS_PENDING || r.Status == proto.Status_STATUS_APPROVED) && !now.Before(r.ExpiresAt) {
		return proto.Status_STATUS_EXPIRED
	}
	return r.Status
}

func (r record) visibleTo(c Caller) bool {
	return c.ID == r.Requester || r.Policy.Eligible(r.Requester, c.ID, c.Roles)
}

func (r record) view(now time.Time) *proto.Approval {
	a := &proto.Approval{
		ApprovalId: r.ID, Status: r.status(now), Requester: r.Requester, Audience: r.Audience,
		Resource: r.Resource, Actions: r.Actions, Parameters: r.Parameters, Justification: r.Justification,
		Policy: r.PolicyName, PolicyVersion: r.Policy.Version, Lifetime: durationpb.New(r.Lifetime),
		CreateTime: timestamppb.New(r.CreatedAt), ExpireTime: timestamppb.New(r.ExpiresAt),
	}
	for _, d := range r.Decisions {
		a.Decisions = append(a.Decisions, &proto.Decision{Approver: d.Approver, Approve: d.Approve, DecideTime: timestamppb.New(d.DecidedAt)})
	}
	return a
}

// entry is what goes in the log: digests only, because the log can never be edited.
func entry(kind, id, digest string) []byte {
	return []byte("approvals-log/v1\n" + kind + "\n" + id + "\n" + digest + "\n")
}

func digestOf(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return attest.ResourceSubject(string(raw)).Digest["sha256"], nil
}

func caller(ctx context.Context) (Caller, error) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	if !ok {
		return Caller{}, status.Error(codes.Unauthenticated, "not authenticated")
	}
	return c, nil
}

func errNotFound() error { return status.Error(codes.NotFound, "no such approval") }

func (s *Service) validate(req *proto.CreateApprovalRequest) (time.Duration, error) {
	bad := func(format string, args ...any) (time.Duration, error) {
		return 0, status.Errorf(codes.InvalidArgument, format, args...)
	}
	named := func(v string) bool { return v != "" && len(v) <= maxName }
	if !named(req.GetResource()) || !named(req.GetAudience()) {
		return bad("resource and audience are required, up to %d bytes", maxName)
	}
	if n := len(req.GetActions()); n == 0 || n > maxActions || slices.ContainsFunc(req.GetActions(), func(a string) bool { return !named(a) }) {
		return bad("between 1 and %d actions are required", maxActions)
	}
	if len(req.GetParameters()) > maxParameters {
		return bad("at most %d parameters", maxParameters)
	}
	for k, v := range req.GetParameters() {
		if !named(k) || len(v) > maxName {
			return bad("parameters are limited to %d bytes", maxName)
		}
	}
	if len(req.GetJustification()) > maxJustification {
		return bad("justification is limited to %d bytes", maxJustification)
	}
	if req.GetLifetime() == nil {
		return s.maxLifetime, nil
	}
	lifetime := req.GetLifetime().AsDuration()
	if req.GetLifetime().CheckValid() != nil || lifetime <= 0 || lifetime > s.maxLifetime {
		return bad("lifetime must be positive and at most %s", s.maxLifetime)
	}
	return lifetime, nil
}

// CreateApproval records a request under the first policy that covers it.
func (s *Service) CreateApproval(ctx context.Context, req *proto.CreateApprovalRequest) (*proto.CreateApprovalResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	lifetime, err := s.validate(req)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(s.policies, func(p Policy) bool { return p.covers(req.GetResource(), req.GetActions()) })
	if i < 0 {
		return nil, status.Error(codes.FailedPrecondition, "no policy covers these actions on this resource")
	}
	now := s.now().UTC()
	r := record{
		ID: rand.Text(), Requester: c.ID, Audience: req.GetAudience(), Resource: req.GetResource(),
		Actions: req.GetActions(), Parameters: req.GetParameters(), Justification: req.GetJustification(),
		Lifetime: lifetime, PolicyName: s.policies[i].Name, Policy: s.policies[i].Policy,
		Status: proto.Status_STATUS_PENDING, CreatedAt: now,
		// A request nobody answers lapses after the same limit.
		ExpiresAt: now.Add(s.maxLifetime),
	}
	digest, err := digestOf(r)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if _, err := s.ledger.Create(ctx, r.ID, ledger.Change{Data: data, Entries: [][]byte{entry("request", r.ID, digest)}}); err != nil {
		return nil, err
	}
	return &proto.CreateApprovalResponse{Approval: r.view(now)}, nil
}

func (s *Service) load(ctx context.Context, id string) (record, error) {
	var r record
	data, err := s.ledger.Get(ctx, id)
	if errors.Is(err, ledger.ErrNotFound) {
		return r, errNotFound()
	}
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(data, &r)
}

// visible loads an approval the caller may see. Others look the same as missing.
func (s *Service) visible(ctx context.Context, id string) (record, Caller, error) {
	c, err := caller(ctx)
	if err != nil {
		return record{}, c, err
	}
	r, err := s.load(ctx, id)
	if err == nil && !r.visibleTo(c) {
		err = errNotFound()
	}
	return r, c, err
}

// update changes an approval the caller may see, with nothing else writing in between.
func (s *Service) update(ctx context.Context, id string, change func(c Caller, r *record, now time.Time, next int64) ([][]byte, error)) (*proto.Approval, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	var view *proto.Approval
	err = s.ledger.Update(ctx, id, func(data []byte, next int64) (ledger.Change, error) {
		var r record
		if err := json.Unmarshal(data, &r); err != nil {
			return ledger.Change{}, err
		}
		if !r.visibleTo(c) {
			return ledger.Change{}, errNotFound()
		}
		now := s.now().UTC()
		entries, err := change(c, &r, now, next)
		if err != nil {
			return ledger.Change{}, err
		}
		view = r.view(now)
		data, err = json.Marshal(r)
		return ledger.Change{Data: data, Entries: entries}, err
	})
	if errors.Is(err, ledger.ErrNotFound) {
		return nil, errNotFound()
	}
	return view, err
}

// GetApproval returns one approval.
func (s *Service) GetApproval(ctx context.Context, req *proto.GetApprovalRequest) (*proto.GetApprovalResponse, error) {
	r, _, err := s.visible(ctx, req.GetApprovalId())
	if err != nil {
		return nil, err
	}
	return &proto.GetApprovalResponse{Approval: r.view(s.now())}, nil
}

// ListApprovals returns the approvals the caller may see, oldest first.
func (s *Service) ListApprovals(ctx context.Context, req *proto.ListApprovalsRequest) (*proto.ListApprovalsResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	size := int(req.GetPageSize())
	if size <= 0 || size > maxPage {
		size = maxPage
	}
	var position int64
	if token := req.GetPageToken(); token != "" {
		if position, err = strconv.ParseInt(token, 10, 64); err != nil {
			return nil, status.Error(codes.InvalidArgument, "bad page token")
		}
	}
	res, now := &proto.ListApprovalsResponse{}, s.now()
	// shortcut: visibility is filtered here, index it once there are many thousands of approvals.
	for {
		rows, err := s.ledger.List(ctx, position, maxPage)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			var r record
			if err := json.Unmarshal(row.Data, &r); err != nil {
				return nil, err
			}
			if r.visibleTo(c) {
				if len(res.Approvals) == size {
					res.NextPageToken = strconv.FormatInt(position, 10)
					return res, nil
				}
				res.Approvals = append(res.Approvals, r.view(now))
			}
			position = row.Position
		}
		if len(rows) < maxPage {
			return res, nil
		}
	}
}

// Decide records one person's signed answer, and signs the approval once the policy is satisfied.
func (s *Service) Decide(ctx context.Context, req *proto.DecideRequest) (*proto.DecideResponse, error) {
	view, err := s.update(ctx, req.GetApprovalId(), func(c Caller, r *record, now time.Time, next int64) ([][]byte, error) {
		if !c.Person || !r.Policy.Eligible(r.Requester, c.ID, c.Roles) {
			return nil, status.Error(codes.PermissionDenied, "you cannot decide on this request")
		}
		if r.status(now) != proto.Status_STATUS_PENDING {
			return nil, status.Error(codes.FailedPrecondition, "the request is not pending")
		}
		if slices.ContainsFunc(r.Decisions, func(d decision) bool { return d.Approver == c.ID }) {
			return nil, status.Error(codes.AlreadyExists, "you have already decided")
		}
		env, err := attest.SignDecision(r.Resource, attest.Decision{
			ApprovalID: r.ID, Approver: c.ID, Approve: req.GetApprove(), Roles: c.Roles,
			DecidedAt: now, PolicyVersion: r.Policy.Version,
		}, s.signers...)
		if err != nil {
			return nil, err
		}
		r.Decisions = append(r.Decisions, decision{c.ID, req.GetApprove(), c.Roles, now, env})
		entries := [][]byte{entry("decision", r.ID, attest.Digest(env))}

		switch r.outcome() {
		case policy.Rejected:
			r.Status = proto.Status_STATUS_REJECTED
		case policy.Approved:
			approval, err := s.sign(r, now)
			if err != nil {
				return nil, err
			}
			r.Status, r.ExpiresAt, r.Approval = proto.Status_STATUS_APPROVED, now.Add(r.Lifetime), &approval
			r.LogEntry = entry("approval", r.ID, attest.Digest(approval))
			r.LogIndex = next + int64(len(entries))
			entries = append(entries, r.LogEntry)
		case policy.Pending:
		}
		return entries, nil
	})
	if err != nil {
		return nil, err
	}
	return &proto.DecideResponse{Approval: view}, nil
}

func (r record) outcome() policy.Outcome {
	var decisions []policy.Decision
	for _, d := range r.Decisions {
		decisions = append(decisions, policy.Decision{Approver: d.Approver, Approve: d.Approve, Roles: d.Roles})
	}
	return r.Policy.Evaluate(r.Requester, decisions)
}

func (s *Service) sign(r *record, now time.Time) (attest.Envelope, error) {
	a := attest.Approval{
		ApprovalID: r.ID, Requester: r.Requester, Audience: r.Audience,
		Scope:     attest.Scope{Actions: r.Actions, Parameters: r.Parameters},
		NotBefore: now, ExpiresAt: now.Add(r.Lifetime), PolicyVersion: r.Policy.Version,
	}
	for _, d := range r.Decisions {
		a.Approvers = append(a.Approvers, d.Approver)
		a.Decisions = append(a.Decisions, attest.Digest(d.Envelope))
	}
	return attest.SignApproval(r.Resource, a, s.signers...)
}

// Cancel withdraws a pending request.
func (s *Service) Cancel(ctx context.Context, req *proto.CancelRequest) (*proto.CancelResponse, error) {
	view, err := s.end(ctx, req.GetApprovalId(), "cancel", proto.Status_STATUS_PENDING, proto.Status_STATUS_CANCELLED,
		func(c Caller, r *record) bool { return c.ID == r.Requester })
	if err != nil {
		return nil, err
	}
	return &proto.CancelResponse{Approval: view}, nil
}

// Revoke ends an approval early.
func (s *Service) Revoke(ctx context.Context, req *proto.RevokeRequest) (*proto.RevokeResponse, error) {
	view, err := s.end(ctx, req.GetApprovalId(), "revoke", proto.Status_STATUS_APPROVED, proto.Status_STATUS_REVOKED,
		func(Caller, *record) bool { return true }) // anyone who can see it: stopping is the safe direction
	if err != nil {
		return nil, err
	}
	return &proto.RevokeResponse{Approval: view}, nil
}

func (s *Service) end(ctx context.Context, id, kind string, from, to proto.Status, allowed func(Caller, *record) bool) (*proto.Approval, error) {
	return s.update(ctx, id, func(c Caller, r *record, now time.Time, _ int64) ([][]byte, error) {
		if !allowed(c, r) {
			return nil, status.Errorf(codes.PermissionDenied, "you cannot %s this request", kind)
		}
		if r.status(now) != from {
			return nil, status.Error(codes.FailedPrecondition, fmt.Sprintf("cannot %s in the current status", kind))
		}
		r.Status = to
		digest, err := digestOf([]string{r.ID, c.ID, now.Format(time.RFC3339Nano)})
		if err != nil {
			return nil, err
		}
		return [][]byte{entry(kind, r.ID, digest)}, nil
	})
}

// GetAttestation returns everything needed to check an approval offline. It cannot show revocation.
func (s *Service) GetAttestation(ctx context.Context, req *proto.GetAttestationRequest) (*proto.GetAttestationResponse, error) {
	r, _, err := s.visible(ctx, req.GetApprovalId())
	if err != nil {
		return nil, err
	}
	if r.Approval == nil {
		return nil, status.Error(codes.FailedPrecondition, "the request has not been approved")
	}
	checkpoint, size, err := s.ledger.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	proof, err := s.ledger.InclusionProof(ctx, size, r.LogIndex)
	if err != nil {
		return nil, err
	}
	res := &proto.GetAttestationResponse{
		Approval: toProto(*r.Approval),
		Log:      &proto.LogProof{Index: r.LogIndex, TreeSize: size, Hashes: hashes(proof), Checkpoint: string(checkpoint), Entry: r.LogEntry},
	}
	for _, d := range r.Decisions {
		res.Decisions = append(res.Decisions, toProto(d.Envelope))
	}
	return res, nil
}

// Verify checks, for the approval's audience, that it covers a use now.
func (s *Service) Verify(ctx context.Context, req *proto.VerifyRequest) (*proto.VerifyResponse, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	invalid := func(reason string) (*proto.VerifyResponse, error) {
		return &proto.VerifyResponse{Reason: reason}, nil
	}
	env := fromProto(req.GetApproval())
	a, err := attest.OpenApproval(env, s.keys)
	if err != nil {
		return invalid(err.Error())
	}
	if a.Audience != c.ID {
		return invalid("wrong audience")
	}
	r, err := s.load(ctx, a.ApprovalID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if r.Approval == nil || attest.Digest(*r.Approval) != attest.Digest(env) || r.status(now) != proto.Status_STATUS_APPROVED {
		return invalid("the approval is not in force")
	}
	var decisions []attest.Envelope
	for _, d := range r.Decisions {
		decisions = append(decisions, d.Envelope)
	}
	if _, err := attest.Check(env, decisions, s.keys, attest.Use{
		Presenter: req.GetPresenter(), Audience: c.ID, Resource: req.GetResource(), Action: req.GetAction(),
		Parameters: req.GetParameters(), At: now,
	}); err != nil {
		return invalid(err.Error())
	}
	if r.outcome() != policy.Approved {
		return invalid("the decisions do not satisfy the policy")
	}
	return &proto.VerifyResponse{Valid: true}, nil
}
