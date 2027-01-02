---
type: reference
title: Proxmox engine API
description: Paths, fields, operations, and example responses for the Proxmox secrets engine.
tags: [openbao, proxmox, api]
timestamp: 2027-01-01T00:00:00Z
---

Examples use `proxmox` as the mount path. Replace example identities and names
with values from your own environment. Any secret shown below is a placeholder.

## `config`

| OpenBao operation | HTTP method | Success response |
| --- | --- | --- |
| Read | `GET` | `200`: `endpoint`, `token_id`, `ca_cert`, `timeout`; `204` if not configured |
| Create or update | `POST` or `PUT` | `204`: no response body |

Fields accepted on create and update:

| Field | Type | Description |
| --- | --- | --- |
| `endpoint` | string | HTTPS Proxmox API URL. Required when creating configuration. A change needs `token_secret` in the same request. |
| `token_id` | string | Management token ID in `user@realm!token` form. Required when creating configuration. |
| `token_secret` | string | Management token secret. Required when creating configuration and omitted from reads. |
| `ca_cert` | string | Optional PEM CA certificates added to system roots; `@/path/to/ca.pem` reads a file. A change needs `token_secret` in the same request. |
| `timeout` | duration | Request timeout from `1s` through `30s`; defaults to `30s`. |

```sh
bao write proxmox/config \
  endpoint='https://pve.example.invalid:8006' \
  token_id='manager@pve!openbao' \
  token_secret=@"${PROXMOX_TOKEN_SECRET_FILE:?Set the path to a protected token file}" \
  timeout=30s
bao read proxmox/config
```

Example read response:

```text
endpoint    https://pve.example.invalid:8006/api2/json
token_id    manager@pve!openbao
ca_cert
timeout     30
```

## `config/rotate-root`

| OpenBao operation | HTTP method | Fields | Success response |
| --- | --- | --- | --- |
| Update | `POST` or `PUT` | None | `200`: `token_id` |

```sh
bao write -f proxmox/config/rotate-root
```

Example response:

```text
token_id    manager@pve!bao-root-example
```

The response contains the replacement token ID. Its secret stays in the
engine's protected configuration.

## `creds/<name>`

| OpenBao operation | HTTP method | Fields | Success response |
| --- | --- | --- | --- |
| Read | `GET` | Role name is part of the path | `200`: `token_id`, `token_id_full`, `secret`, and lease metadata; `204` if the role does not exist |

```sh
bao read proxmox/creds/reader
```

Example response:

```text
token_id        bao-example-id
token_id_full   reader@pve!bao-example-id
secret          <made-up-example-secret>
lease_id        proxmox/creds/reader/example-lease
lease_duration  900
renewable       true
```

Protect this response as a credential. The lease can be renewed or revoked
with the returned lease ID.

## `roles`

| OpenBao operation | HTTP method | Fields | Success response |
| --- | --- | --- | --- |
| List | `LIST` | `after` (string), `limit` (integer) | `200`: `keys` |

`after` is the name after which the page starts. `limit` sets the maximum
number of names; an omitted or non-positive value returns all names.

```sh
bao list proxmox/roles
```

Example response:

```text
Keys
----
reader
writer
```

## `roles/<name>`

| OpenBao operation | HTTP method | Success response |
| --- | --- | --- |
| Read | `GET` | `200`: role settings; `204` if the role does not exist |
| Create or update | `POST` or `PUT` | `204`: no response body |
| Delete | `DELETE` | `204`: no response body |

Fields accepted on create and update:

| Field | Type | Description |
| --- | --- | --- |
| `user` | string | Target identity in `user@realm` form. |
| `auto_create_user` | boolean | Create a missing PVE-realm user during issuance; defaults to `false`. An existing user must belong to the engine. |
| `pve_role` | string | Existing PVE role. Set exactly one of `pve_role` or `privileges`. |
| `privileges` | string list | PVE privileges for a managed role, separated by commas or as a JSON array. Set exactly one of `privileges` or `pve_role`. |
| `acl_path` | string | Absolute PVE ACL path. |
| `propagate` | boolean | Apply the ACL to child paths; defaults to `false`. |
| `ttl` | duration | Default lease duration; zero uses the mount default. |
| `max_ttl` | duration | Maximum lease duration; zero uses the mount maximum. |

```sh
bao write proxmox/roles/reader \
  user='reader@pve' pve_role=PVEAuditor acl_path=/vms \
  auto_create_user=false propagate=false ttl=15m max_ttl=1h
bao read proxmox/roles/reader
```

Example read response:

```text
user             reader@pve
auto_create_user false
pve_role         PVEAuditor
privileges       []
acl_path         /vms
propagate        false
ttl              900
max_ttl          3600
```

## `static-roles`

| OpenBao operation | HTTP method | Fields | Success response |
| --- | --- | --- | --- |
| List | `LIST` | `after` (string), `limit` (integer) | `200`: `keys` |

`after` is the name after which the page starts. `limit` sets the maximum
number of names; an omitted or non-positive value returns all names.

```sh
bao list proxmox/static-roles
```

Example response:

```text
Keys
----
reader
```

## `static-roles/<name>`

| OpenBao operation | HTTP method | Success response |
| --- | --- | --- |
| Read | `GET` | `200`: static role settings; `204` if the role does not exist |
| Create or update | `POST` or `PUT` | `204`: no response body |
| Delete | `DELETE` | `204`: no response body |

Fields accepted on create and update:

| Field | Type | Description |
| --- | --- | --- |
| `user` | string | Target identity in `user@realm` form. |
| `auto_create_user` | boolean | Create a missing PVE-realm user during rotation; defaults to `false`. |
| `pve_role` | string | Existing PVE role. Set exactly one of `pve_role` or `privileges`. |
| `privileges` | string list | PVE privileges for a managed role, separated by commas or as a JSON array. Set exactly one of `privileges` or `pve_role`. |
| `acl_path` | string | Absolute PVE ACL path. |
| `propagate` | boolean | Apply the ACL to child paths; defaults to `false`. |
| `rotation_period` | duration | Required interval from one minute through 365 days. |

```sh
bao write proxmox/static-roles/reader \
  user='reader@pve' pve_role=PVEAuditor acl_path=/vms \
  auto_create_user=false propagate=false rotation_period=24h
bao read proxmox/static-roles/reader
```

Example read response:

```text
user             reader@pve
auto_create_user false
pve_role         PVEAuditor
privileges       []
acl_path         /vms
propagate        false
rotation_period  86400
```

## `static-creds/<name>`

| OpenBao operation | HTTP method | Fields | Success response |
| --- | --- | --- | --- |
| Read | `GET` | Static role name is part of the path | `200`: see response fields below; `204` if the role does not exist |

The `200` response contains `token_id`, `token_id_full`, `secret`,
`rotation_period`, `last_rotation`, `next_rotation`, and `ttl`.

```sh
bao read proxmox/static-creds/reader
```

Example response:

```text
token_id        bao-example-id
token_id_full   reader@pve!bao-example-id
secret          <made-up-example-secret>
rotation_period 86400
last_rotation   1798500000
next_rotation   1798586400
ttl             86400
```

This token has no OpenBao lease. The `ttl` value counts down to its scheduled
rotation.
