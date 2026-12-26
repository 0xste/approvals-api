# Your own service's actions

For business logic no product knows about: a refund, a data export, a limit increase. The service is
both the checker (the audience) and what carries out the action.

## Flow
1. The service, or a person, requests approval: resource `app://billing/customers/123`, action `refund`,
   parameters `{"amount": "500.00", "currency": "GBP"}`, subject the user who will carry it out, audience
   the service.
2. People decide.
3. The user triggers the action with the approval id.
4. The service authenticates the user, calls `Verify` with the values **it is about to use**, and only
   then acts.

- Policy: `{"resource": "app://billing/*", "actions": ["refund"], "rules": [...]}`.
- Parameters match exactly. "Up to 500" needs policy conditions, which are not built.
- Anything that must happen once needs a single-use policy, and the service should still make the action
  idempotent.

```gherkin
Scenario: The approved refund goes through once
  Given a single-use approval to refund "500.00" to customer "123"
  When the refund of "500.00" is made with it
  Then it succeeds
  And making it again is refused

Scenario: A different amount is refused
  Given an approval to refund "500.00" to customer "123"
  When a refund of "5000.00" is made with it
  Then it is refused
```
