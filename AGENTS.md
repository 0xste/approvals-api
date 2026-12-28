# Agent instructions

gRPC service with an HTTP gateway. `proto/*.proto` is the source; `proto/gen` is generated.
These defaults apply unless the owner says otherwise.

## Code
- Follow the Google Go Style Guide (https://google.github.io/styleguide/go/) and run `gofmt`.
- Standard library first. A new dependency needs a reason.
- Never discard an error silently. Standard `testing`, table-driven tests.
- Don't hand-edit generated code.

## Testing
- API behaviour is a Gherkin scenario in `e2e/features/`, run by godog against the built binary.
- Other logic gets table-driven tests. A bug fix starts with a test that fails.

## Checking
- `pre-commit install` once. CI runs `pre-commit run --all-files` and `go test -race ./...` and `go test -tags e2e ./e2e`.
- Add a new check to `.pre-commit-config.yaml`, not to the workflow.
- Update the README in the same change as the behaviour.

## Git
- Branch and open a PR. Semantic commits (`feat:`, `fix:`, `chore:`), with PR titles to match.
- Link the source (ticket, issue, document) in commits and PRs.
- No secrets or personal data, including commit emails.
- Pin actions to a full commit SHA with the version in a comment.
