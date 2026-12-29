---
type: reference
title: Proxmox permissions
description: Provider API routes and permissions used by the Proxmox secrets engine.
tags: [openbao, proxmox, permissions]
timestamp: 2026-12-29T00:00:00Z
---

The management token must use privilege separation. The routes below are the
Proxmox API calls made by the engine. Authorization names and conditions are
from the [Proxmox VE API viewer](https://pve.proxmox.com/pve-docs/api-viewer/).

* **`GET /version`**: `user=all`; no privilege is listed.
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
* `Realm.AllocateUser` on each target user's realm and `Permissions.Modify` on
  `/` because token renewal updates a token belonging to another user. The
  same realm grant lets the engine create a user when `auto_create_user=true`.

The engine creates tokens with privilege separation enabled, so the extra
privileges the viewer lists for creating or changing a token without
privilege separation do not apply. It does not change group membership when it
creates a user.

The API viewer does not state the exact privilege required for `GET
/access/acl`; that requirement is not verified here. Keep the documented
`Permissions.Modify` grant scoped to paths the engine manages.
