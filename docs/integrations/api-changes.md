# API changes the integrations need

Status: **proposal, for review**. Not built.

## 1. Subject
`CreateApprovalRequest.subject` and `Approval.subject`: who may use the approval. It defaults to the
requester, is part of the signed statement, and is what `Verify`'s `presenter` must equal. This replaces
"the presenter is the authenticated requester" in design decision 2.

- **The subject cannot approve**, just as the requester cannot. Otherwise naming someone else as
  requester lets a person approve their own action.
- The subject can see the approval.

## 2. Verify by approval id
`VerifyRequest` takes `approval_id` or the envelope, not both. Only the audience gets an answer, and an
unknown id and someone else's look the same. The audience can also read approvals that name it.

## 3. More than one issuer
Listed in the policy file, for machines only. Clerk stays the one issuer for people.

```json
{ "issuers": [{ "name": "github", "url": "https://token.actions.githubusercontent.com",
                "jwks_url": "https://token.actions.githubusercontent.com/.well-known/jwks",
                "audience": "https://approvals.example.com", "subjects": ["repo:my-org/"] }] }
```

- A caller's id is `github:<sub>`, and never has roles, so it cannot approve.
- **`audience` is required**: without it, a token a workflow made for another service works here.
- **`subjects` is required**, a list of prefixes: any repository on GitHub can get a token from that
  issuer.
- Clerk ids containing `:` are refused, so one issuer cannot pose as another.

## 4. Single use
`"single_use": true` on a policy. It is in the signed statement and the approval. The first successful
`Verify` marks the approval `STATUS_USED` and logs it, in one transaction.

- If the action then fails, the approval is spent: ask again.
- Only `Verify` can enforce it. Offline verification must refuse single-use approvals.
- **Not for Kubernetes admission**: dry runs and retries call the checker more than once.

```gherkin
Scenario: The subject, not the requester, uses the approval
  Given "sam" asks for an approval with subject "deploy-bot"
  When it is approved
  Then verifying it for "deploy-bot" is valid
  And verifying it for "sam" is invalid

Scenario: The subject cannot approve
  Given "sam" asks for an approval with subject "alice"
  When "alice" approves it
  Then the call is refused

Scenario: A stranger's workflow
  Given the github issuer allows "repo:my-org/"
  When a token for "repo:someone-else/x:environment:prod" asks for an approval
  Then the call is refused

Scenario: Two checks at once of a single-use approval
  Given an approved single-use approval
  When two checkers verify it at the same moment
  Then exactly one is told it is valid
```
