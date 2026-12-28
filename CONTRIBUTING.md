# Contributing

Pull requests are limited to collaborators. Open an issue to suggest a change.

1. `pre-commit install`, once.
2. Branch from `main`. One concern per pull request.
3. Use semantic commits (`feat:`, `fix:`, `chore:`), with the pull request title to match.
4. Run `pre-commit run --all-files`, `go test -race ./...` and `go test -tags e2e ./e2e`.

Coding rules are in [AGENTS.md](AGENTS.md).
