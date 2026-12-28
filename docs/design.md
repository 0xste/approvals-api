# Design: cryptographically native approvals

Status: **proposal, for review**. Nothing here is implemented.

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

Keys stay in a KMS or HSM. Public keys are published as a JWK Set
([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) with stable ids, and rotate with overlap.
Offline verification cannot see revocation: use `Verify` for anything destructive.

### Identity
[Clerk](https://clerk.com/docs) first. The service verifies Clerk's JWT against Clerk's published keys
and takes the caller's identity from it. `IdentityProvider` gains `IDP_CLERK`. How machine callers
authenticate is still to be designed.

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
- An append-only, tamper-evident audit log of requests, decisions, issues and revocations.

## Decided
1. DSSE with in-toto statements.
2. Reusable while provenance and scope hold.
3. Each decision is signed, as well as the result.
4. Clerk is the first identity provider.

## Still open
- Signing algorithm (`ES256` or `Ed25519`) and which KMS.
- Longest allowed lifetime for a reusable approval.
