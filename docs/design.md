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

### The signed artefact
A JWT ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)) signed as a JWS
([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)), so any language can verify it.

| Claim | Meaning |
|---|---|
| `iss`, `aud` | this service, and who the approval is for |
| `sub` | the requester |
| `jti` | the approval id |
| `iat`, `nbf`, `exp` | validity; short lived by default |
| `action`, `resource` | what was approved |
| `params_sha256` | hash of the exact parameters, so they cannot be swapped |
| `approvers`, `policy` | who approved, under which policy version |

- One algorithm, set by the server (`ES256` or `EdDSA`). Verifiers reject any other, including `none`
  ([RFC 8725](https://www.rfc-editor.org/rfc/rfc8725)).
- Keys stay in a KMS or HSM. Public keys are published as a JWK Set
  ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) with a `kid`, and rotate with overlap.
- Verifying a signature offline cannot see revocation. `Verify` can, so use it for anything destructive.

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
  rpc IssueToken(IssueTokenRequest) returns (IssueTokenResponse); // POST /v1/approvals/{approval_id}:issue
  rpc Verify(VerifyRequest) returns (VerifyResponse);       // POST /v1/tokens:verify
}
```
The requester and approver are taken from the authenticated caller, never from the request body.
Users, roles and functions stay, renamed to `lower_snake_case` with paging.

### Still needed even with a secured network
- Authenticate every caller (OIDC or mTLS): the claims are only as true as the identity behind them.
- An append-only, tamper-evident audit log of requests, decisions, issues and revocations.

## To decide
1. JWT, or [DSSE](https://github.com/secure-systems-lab/dsse) with in-toto statements for the Sigstore tooling?
2. May an approval be used once, or many times until it expires?
3. Do we sign each approver's decision too, or only the final result?
4. Which identity provider comes first?
