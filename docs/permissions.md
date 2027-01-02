---
type: reference
title: Proxmox permissions
description: Provider API routes and permissions used by the Proxmox secrets engine, and the policy of a caller.
tags: [openbao, proxmox, permissions]
timestamp: 2027-01-01T00:00:00Z
---

The management token must use privilege separation. The routes below are the
Proxmox API calls made by the engine. Authorization names and conditions are
from the [Proxmox VE API viewer](https://pve.proxmox.com/pve-docs/api-viewer/).

* **`GET /version`**: `user=all`, which means every authenticated user; no
  privilege is needed.
* **`GET /access/users`**: Results include users for whom the caller has
  `User.Modify` or `Sys.Audit` on `/access/groups` or a group the user belongs
  to. The authenticated user is always included.
* **`POST /access/users`**: `Realm.AllocateUser` on `/access/realm/<realm>`.
  The request also needs `User.Modify` on `/access/groups` when it supplies no
  groups.
* **`GET /access/users/{userid}`**: `User.Modify` or `Sys.Audit` on a group the
  user belongs to.
* **`DELETE /access/users/{userid}`**: `Realm.AllocateUser` on the user's realm
  and `User.Modify` on the user's group.
* **`GET /access/users/{userid}/token`**: The user itself or `User.Modify` on
  that user's group.
* **`GET` and `DELETE /access/users/{userid}/token/{tokenid}`**: The user itself
  or `User.Modify` on that user's group.
* **`POST /access/users/{userid}/token/{tokenid}`**: The user itself or
  `User.Modify` on that user's group. Creating without privilege separation
  also requires `Realm.AllocateUser` on the user's realm and
  `Permissions.Modify` on `/`.
* **`PUT /access/users/{userid}/token/{tokenid}`**: The user itself or
  `User.Modify` on that user's group. Updating another user's token, regenerating
  its secret, or leaving privilege separation disabled also requires
  `Realm.AllocateUser` on the user's realm and `Permissions.Modify` on `/`.
* **`GET /access/roles` and `GET /access/roles/{roleid}`**: `user=all`; no
  privilege is listed.
* **`POST /access/roles` and `DELETE /access/roles/{roleid}`**: `Sys.Modify` on
  `/access`.
* **`GET /access/acl`**: Results are restricted to ACL objects the caller has
  rights to modify. The viewer does not name a specific privilege for this
  read.
* **`PUT /access/acl`**: `Permissions.Modify` on the ACL request's `{path}`.
* **`GET /access/permissions`**: A user or token can read its own permissions.
  Reading another user's or token's permissions requires `Sys.Audit` on
  `/access`.

## Minimum grants for engine use

For roles that target users other than the management user, scope these rights
to the relevant paths and groups:

* `Sys.Audit` on `/access` so the engine can inspect a target user's effective
  permissions.
* `Sys.Audit` and `User.Modify` on `/access/groups` or the relevant groups so
  the engine can read and manage target users and their API tokens.
* `Sys.Modify` on `/access` to create and remove the engine-owned PVE roles.
* `Permissions.Modify` on each configured `acl_path` to add and remove token
  ACLs.
* `Realm.AllocateUser` on each target user's realm, only when
  `auto_create_user=true`.

The engine creates and renews every token with privilege separation and never
regenerates a secret, so it does not need `Permissions.Modify` on `/`, unless a
role uses `/` as its `acl_path`. It does not change group membership when it
creates a user.

The API viewer does not state the exact privilege required for `GET
/access/acl`; that requirement is not verified here. Keep the documented
`Permissions.Modify` grant scoped to paths the engine manages.

## Policy of a caller

A caller needs `read` on the one role it uses, and nothing else of this engine:

```hcl
path "proxmox/creds/reader" {
  capabilities = ["read"]
}
```

A caller of a static role needs `read` on `proxmox/static-creds/<name>` instead.

Give the right to write `config`, `roles/*` and `static-roles/*` to administrators only. The `default` policy of OpenBao already
lets a caller renew its own lease.
