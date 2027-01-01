# Agent instructions

Read `~/.agents/agentsmd/rules/on-demand/openbao-plugins.md` before you change anything here. If that file is missing, these rules hold:

- The engine lies in `secrets/proxmox/`, its program in `secrets/proxmox/cmd/main.go`, documents in `docs/`. No Go file goes into the root.
- Use only `github.com/openbao/openbao/sdk/v2` and `api/v2`, and what the SDK has before you write a helper.
- Every path is complete: `TestPathsComplete` has to pass. An unknown field is refused.
- Never log a sensitive value and never return it when the configuration is read.
- A standby node forwards every request that writes or calls the provider. A read, merge and write runs in a transaction or under a lock.
- Before you push: `gofmt -l .` prints nothing, `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...` pass.
