---
type: guide
title: Build and test
description: Build the plugin and run its local test suites.
tags: [openbao, proxmox, testing]
timestamp: 2026-12-05T06:55:00Z
---

Enter the repository's development shell, then use the standard Go commands:

```sh
nix develop
go build -o openbao-plugin-secrets-proxmox ./secrets/proxmox/cmd
go test -race ./...
BAO_TEST_BINARY=bao go test -race -run '^(TestOpenBaoMounts|TestThreeNodes)$' -v ./secrets/proxmox
```

The dependency baseline is Go 1.27, OpenBao SDK/API v2.7.1, and
`github.com/luthermonson/go-proxmox` v0.12.0. The tests cover privilege
separation, ACLs, renewal limits, cleanup retries, provisioning recovery,
management-token replacement, scheduled static rotation, and
management-secret omission. They also cover standby nodes, a change of the
active node, lost Proxmox answers, and late storage errors. The opt-in OpenBao test builds and registers
the plugin in an isolated, loopback-only development server. It exercises
issuance, renewal, revocation, automatic expiry, parent-token revocation, and
static credential reads and replacement, and two independent mounts against
TLS fixtures. These checks do not contact a real Proxmox node.

The live acceptance test is skipped unless `BAO_ACC=1`. It requires
`PROXMOX_ENDPOINT`, `PROXMOX_TOKEN_ID`, and `PROXMOX_TOKEN_SECRET`; optional
`PROXMOX_CA_CERT` supplies an additional CA certificate. Run it with:

```sh
BAO_ACC=1 go test ./secrets/proxmox -run '^TestAcceptance$' -v
```

The test creates a short-lived user role and token, checks token access, revokes
the lease, confirms access is denied, and cleans up the created resources.
