# approvals-api

API for approvals that are signed, logged and verifiable, over gRPC and HTTP. A service asks, people
with the right roles decide, and the result is a signed attestation the receiving service can check.
See the [design](docs/design.md), the [OpenAPI file](docs/openapi/approvals-v1/openapi.yaml) and, proposed,
[how any system can gate on an approval](docs/integrations/README.md).

The older user, role and function endpoints are not built and return 501.

## Run

Callers authenticate with [Clerk](https://clerk.com/docs) tokens, and a policy file says who must
approve what. Without both settings the approvals API is off.

```sh
APPROVALS_AUTH_ISSUER=https://your-app.clerk.accounts.dev \
APPROVALS_POLICY_FILE=examples/policies.json \
go run ./cmd/approvals   # HTTP :8080, gRPC :8081, metrics :9090
```

| Setting (`APPROVALS_` prefix) | Default | |
|---|---|---|
| `AUTH_ISSUER` | | Clerk Frontend API URL |
| `POLICY_FILE` | | see [the example](examples/policies.json) |
| `MAX_LIFETIME` | `1h` | longest an approval, or a pending request, lasts |
| `DATA_DIR` | `data` (`/data` in the image) | signing keys and the database |
| `LOG_ORIGIN` | `approvals` | names the log in its checkpoints |

Policies are tried in order and the first that covers the resource and all the actions applies. A request
none covers is refused.

### Clerk
- Add a `roles` claim to [session tokens](https://clerk.com/docs/guides/sessions/customize-session-tokens),
  from public metadata, which only your backend can write: `{"roles": "{{user.public_metadata.roles}}"}`.
- Only people (`user_...`) can approve. Roles in machine tokens are ignored.
- Machine tokens must be JWTs with an expiry.

Container (from scratch, non-root):

```sh
docker run --read-only --cap-drop=ALL --security-opt=no-new-privileges -p 8080:8080 \
  -v approvals:/data -v "$PWD/examples/policies.json":/policies.json:ro \
  -e APPROVALS_AUTH_ISSUER=https://your-app.clerk.accounts.dev -e APPROVALS_POLICY_FILE=/policies.json \
  ghcr.io/0xste/approvals-api
```

## Before relying on it
- No TLS: put it behind something that terminates it, on a trusted network.
- Signing keys are files in `DATA_DIR`, with no rotation. Losing them invalidates every approval.
- The log is not yet anchored outside the service, so it is not evidence against whoever operates it.
- One instance only, and no rate limiting.
- People are told apart by a `user_` subject: make sure no machine token can carry one.

Verify where an image was built:

```sh
gh attestation verify oci://ghcr.io/0xste/approvals-api:latest --repo 0xste/approvals-api
```

## License
[Apache-2.0](LICENSE)
