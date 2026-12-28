# Gating any system on an approval

Status: **approved** (2026-12-28). Not yet built.

## Purpose
One place where every system asks "was this signed off?". Each system keeps doing its own work and
refuses a protected action without an approval from here. It is not a list of supported products:
anything that can make an HTTP call can sit behind it.

## The contract
| Who | Does |
|---|---|
| Requester | asks for an approval, naming the resource, action, parameters, subject and audience |
| Approvers | decide, according to the policy |
| Subject | the identity that acts, as the target system knows it |
| Audience | the checker: it authenticates the subject, then calls `Verify` before letting the action happen |

A checker must:
- build the resource, action and parameters from **what is about to happen**, never from what the
  requester says is about to happen
- fail closed: no answer means no
- call `Verify` each time, and not cache a yes, so revocation works
- sit where the subject cannot go round it

## Naming
`<system>://<path>`, lower case, most general part first, so that a policy can match a prefix. The
service treats it as an opaque string: a new system needs a policy and a checker, not a release.

| System | Resource | Actions | Parameters |
|---|---|---|---|
| [GitHub](github.md) | `github://owner/repo/environments/prod` | `deploy` | `sha` |
| [Kubernetes](kubernetes.md) | `k8s://cluster/namespaces/pay/deployments/api` | `create`, `update`, `delete` | `images`, `replicas` |
| [Your service](applications.md) | `app://billing/customers/123` | `refund` | `amount`, `currency` |

## Changes the API needs first
Detail in [api-changes.md](api-changes.md).
1. **A `subject` on each approval**, defaulting to the requester. Today only the requester can use an
   approval, but the one who asks (a person, a pipeline) is often not the one who acts. This changes
   design decision 2.
2. **`Verify` by approval id.** It needs the whole signed envelope, which a checker often cannot be
   handed and cannot fetch.
3. **More than one token issuer**, such as GitHub Actions beside Clerk, with identities kept apart by
   issuer.
4. **Single-use approvals**, chosen by the policy. A reusable approval would let a refund be repeated
   until it expires.

## Before everything depends on it
It becomes a single point of failure and the most valuable thing to attack. So before gating anything
that matters: more than one instance (not SQLite), KMS-held keys, the log anchored elsewhere, rate
limits, and a break-glass route in each checker that is restricted and audited.

## Order
The API changes, then a GitHub checker and a Kubernetes checker (two unlike systems test the naming),
then a client library, then notifications to approvers.
