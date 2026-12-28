package approvals

import (
	"context"
	"errors"

	"golang.org/x/mod/sumdb/tlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/0xste/approvals-api/internal/attest"
	"github.com/0xste/approvals-api/internal/ledger"
	proto "github.com/0xste/approvals-api/proto/gen/approvals/v1"
)

// GetKeys publishes the verification keys.
func (s *Service) GetKeys(context.Context, *proto.GetKeysRequest) (*proto.GetKeysResponse, error) {
	res := &proto.GetKeysResponse{}
	for _, k := range s.keys {
		j := attest.JWKOf(k)
		res.Keys = append(res.Keys, &proto.Key{Kty: j.KeyType, Kid: j.KeyID, Use: j.Use, Alg: j.Algorithm, Crv: j.Curve, X: j.X, Pub: j.Pub})
	}
	return res, nil
}

// GetCheckpoint returns a signed commitment to the whole log.
func (s *Service) GetCheckpoint(ctx context.Context, _ *proto.GetCheckpointRequest) (*proto.GetCheckpointResponse, error) {
	checkpoint, _, err := s.ledger.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	return &proto.GetCheckpointResponse{Checkpoint: string(checkpoint)}, nil
}

// GetInclusionProof proves that an entry is in the log.
func (s *Service) GetInclusionProof(ctx context.Context, req *proto.GetInclusionProofRequest) (*proto.GetInclusionProofResponse, error) {
	proof, err := s.ledger.InclusionProof(ctx, req.GetTreeSize(), req.GetIndex())
	if err != nil {
		return nil, rangeError(err)
	}
	return &proto.GetInclusionProofResponse{Hashes: hashes(proof)}, nil
}

// GetConsistencyProof proves that the log has only been appended to.
func (s *Service) GetConsistencyProof(ctx context.Context, req *proto.GetConsistencyProofRequest) (*proto.GetConsistencyProofResponse, error) {
	proof, err := s.ledger.ConsistencyProof(ctx, req.GetOldSize(), req.GetNewSize())
	if err != nil {
		return nil, rangeError(err)
	}
	return &proto.GetConsistencyProofResponse{Hashes: hashes(proof)}, nil
}

func rangeError(err error) error {
	if errors.Is(err, ledger.ErrRange) {
		return status.Error(codes.OutOfRange, err.Error())
	}
	return err
}

func hashes(in []tlog.Hash) (out [][]byte) {
	for _, h := range in {
		out = append(out, append([]byte(nil), h[:]...))
	}
	return out
}

func toProto(e attest.Envelope) *proto.Envelope {
	out := &proto.Envelope{PayloadType: e.PayloadType, Payload: e.Payload}
	for _, s := range e.Signatures {
		out.Signatures = append(out.Signatures, &proto.Signature{Keyid: s.KeyID, Sig: s.Sig})
	}
	return out
}

func fromProto(e *proto.Envelope) attest.Envelope {
	out := attest.Envelope{PayloadType: e.GetPayloadType(), Payload: e.GetPayload()}
	for _, s := range e.GetSignatures() {
		out.Signatures = append(out.Signatures, attest.Signature{KeyID: s.GetKeyid(), Sig: s.GetSig()})
	}
	return out
}
