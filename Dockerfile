FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /approvals ./cmd/approvals
RUN mkdir /data

# Nothing but the static binary: no shell, package manager or libc.
FROM scratch
LABEL org.opencontainers.image.source=https://github.com/0xste/approvals-api
COPY --from=build /approvals /approvals
# Keys and the ledger. Mount a volume here: it is owned by the service's user.
COPY --from=build --chown=65532:65532 /data /data
ENV APPROVALS_DATA_DIR=/data
USER 65532:65532
EXPOSE 8080 8081 9090
ENTRYPOINT ["/approvals", "--dev=false"]
