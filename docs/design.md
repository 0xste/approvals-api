# Design: cryptographically native approvals

Status: **approved** and implemented (2026-12-28), except what is listed under Later. The older user, role and function API is unchanged.

## Intent
The service issues signed claims that an approval happened, and verifies them. Callers never handle keys.
Access to the service is assumed to be tightly secured.

## Gaps in the current contract (`proto/`)

### Blocking
| Gap | Where |
|---|---|
| `ApproveApproval` does not say which approval | request has only `approver_id` |
| `CreateApproval` returns no approval id | response has only `approver_ids` |
| An approval cannot be read or listed, and cannot be rejected | no RPC, though a rejected status exists |
| Nothing to sign: no action, resource, parameters or expiry | request has `requestor_id` and `role_requested` |
| Callers name themselves | `requestor_id` and `approver_id` come from the body |
| No policy: who may approve, how many, self-approval | nowhere |
| No issuance, verification, revocation or key discovery | nowhere |

### Contract quality
- The zero value of each enum is meaningful (`StatusPending = 0`), so "unset" looks like a real value.
- Field names are not `lower_snake_case`, the package has no version, and `buf lint` reports it.
- No field validation: `field_behaviour.proto` is copied in but unused.
- Timestamps are strings. Lists have no paging. Writes have no idempotency key.
- No error model, authentication scheme or health endpoint. `default_host` is a placeholder.
- `IdentityProviderReference.metadata` is an unrestricted `Any`.

## Proposal

### Lifecycle
`PENDING` to one of `APPROVED`, `REJECTED`, `EXPIRED` or `CANCELLED`. An `APPROVED` request can later be `REVOKED`.
Decisions are append-only. A policy, fixed when the request is made, says who can decide and how many must.

### The signed artefacts
[DSSE](https://github.com/secure-systems-lab/dsse) envelopes
(`payloadType: application/vnd.in-toto+json`) holding [in-toto](https://github.com/in-toto/attestation)
statements. The service signs; callers and approvers never hold keys. There are two predicate types:

- **Decision**, one per approver: approval id, approver, approve or reject, time, policy version.
- **Approval**, the result: what follows, plus the SHA-256 digest of every decision envelope behind it.

| Field | Meaning |
|---|---|
| `subject` | the resource, by name and digest |
| `predicate.approvalId` | the approval |
| `predicate.requester`, `audience` | who may use it, and where |
| `predicate.scope` | allowed actions and parameter constraints |
| `predicate.notBefore`, `expiresAt` | validity |
| `predicate.approvers`, `policy`, `decisions` | provenance |

An approval can be used any number of times while its provenance and scope hold. It is valid for a use only if:

1. The envelope and every referenced decision verify, with a key and algorithm the service publishes.
   `keyid` is only a hint.
2. The decisions satisfy the named policy version.
3. The resource, action and parameters are inside the scope, and the time is inside the validity window.
4. The presenter is the authenticated `requester`, at the named `audience`. A reusable approval must not
   work for whoever copies it.
5. It has not been revoked.
6. Its inclusion proof matches a checkpoint signed by the service.

Keys stay in a KMS or HSM. Public keys are published as a JWK Set
([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) with stable ids, and rotate with overlap.
Offline verification cannot see revocation: use `Verify` for anything destructive.

### Identity
[Clerk](https://clerk.com/docs) first, for people and machines: session tokens for people, and
[JWT machine tokens](https://clerk.com/changelog/2026-02-24-m2m-jwt-tokens) for services and agents.
Both are checked against Clerk's published keys, with no call to Clerk per request. Machine tokens
cannot be revoked, so keep them short lived. `IdentityProvider` gains `IDP_CLERK`.

### Policy
This service evaluates policy. A policy is a list of rules that must **all** pass, each "at least N
approvers holding role R". The requester never counts, one person counts once per policy, and any
rejection rejects. The evaluator sits behind a small interface, so conditions on parameters or time can
be added later with [OPA](https://www.openpolicyagent.org) without changing the API.

### Storage and keys
SQLite (a pure Go driver, so the binary stays static), on a mounted volume. One running instance.
Signing keys are local files for now, behind a signer interface. AWS KMS and anchoring checkpoints in
S3 Object Lock come later: **until checkpoints are anchored, the log is not evidence against the
operator of the service.**

### Transparency log
The service produces it. Every request, decision, approval, cancellation and revocation is appended to a
Merkle tree log ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)), using
[`sumdb/tlog`](https://pkg.go.dev/golang.org/x/mod/sumdb/tlog) rather than our own tree code.

- An entry holds the digest of the signed envelope, not personal data: the log can never be edited.
- An approval is returned only after its entry is in the log, with an inclusion proof and a signed
  checkpoint ([format](https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md)).
- Consistency proofs show that a newer checkpoint only adds to an older one.
- Checkpoints are also sent somewhere the service cannot rewrite, such as write-once storage or an
  independent witness. Without that, whoever holds the service and its key could replace the log.

```proto
rpc GetCheckpoint(GetCheckpointRequest) returns (GetCheckpointResponse);          // GET /v1/log/checkpoint
rpc GetInclusionProof(GetInclusionProofRequest) returns (GetInclusionProofResponse);
rpc GetConsistencyProof(GetConsistencyProofRequest) returns (GetConsistencyProofResponse);
```

### API
```proto
package approvals.v1;

service ApprovalService {
  rpc CreateApproval(CreateApprovalRequest) returns (CreateApprovalResponse); // POST /v1/approvals
  rpc GetApproval(GetApprovalRequest) returns (GetApprovalResponse);          // GET  /v1/approvals/{approval_id}
  rpc ListApprovals(ListApprovalsRequest) returns (ListApprovalsResponse);    // GET  /v1/approvals
  rpc Decide(DecideRequest) returns (DecideResponse);       // POST /v1/approvals/{approval_id}:decide
  rpc Cancel(CancelRequest) returns (CancelResponse);       // POST /v1/approvals/{approval_id}:cancel
  rpc Revoke(RevokeRequest) returns (RevokeResponse);       // POST /v1/approvals/{approval_id}:revoke
  rpc GetAttestation(GetAttestationRequest) returns (GetAttestationResponse); // GET /v1/approvals/{approval_id}/attestation
  rpc Verify(VerifyRequest) returns (VerifyResponse);       // POST /v1/approvals:verify
}
```
The requester and approver are taken from the authenticated caller, never from the request body.
Users, roles and functions stay, renamed to `lower_snake_case` with paging.

### Still needed even with a secured network
- Authenticate every caller (OIDC or mTLS): the claims are only as true as the identity behind them.

## Decided
1. DSSE with in-toto statements.
2. Reusable while provenance and scope hold.
3. Each decision is signed, as well as the result.
4. Clerk is the first identity provider, for people and machines.
5. The longest approval lifetime is one global setting, 1 hour by default. A longer request is rejected,
   not shortened.
6. Two signatures on every envelope, ML-DSA-65
   ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and Ed25519, both required.
7. SQLite storage, local keys first, and N-of-role policy rules.

## Later
- AWS KMS signer. Above 4 KB it needs `EXTERNAL_MU`, so hash first.
- Checkpoints anchored outside the service.
- OPA policies.
