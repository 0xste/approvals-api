# approvals-api

gRPC approvals service with an HTTP gateway. Early skeleton: every endpoint returns 501 Not Implemented.

Run: `go run ./cmd/approvals` (HTTP :8080, gRPC :8081, metrics :9090)

Container (from scratch, non-root):

```sh
docker run --read-only --cap-drop=ALL --security-opt=no-new-privileges -p 8080:8080 ghcr.io/0xste/approvals-api
```

The service has no authentication or TLS yet: don't expose it to an untrusted network.

Verify where an image was built:

```sh
gh attestation verify oci://ghcr.io/0xste/approvals-api:latest --repo 0xste/approvals-api
```
