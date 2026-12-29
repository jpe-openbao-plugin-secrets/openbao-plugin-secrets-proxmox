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

| Proxmox API route | Methods used | API viewer authorization |
| --- | --- | --- |
| `/version` | `GET` | `user=all`; no privilege is listed. |
| `/access/users` | `GET` | Results include users for which the caller has `User.Modify` or `Sys.Audit` on `/access/groups` or a group the user belongs to; the authenticated user is always included. |
| `/access/users` | `POST` | `Realm.AllocateUser` on `/access/realm/<realm>` and `User.Modify` on `/access/groups` when no groups are supplied. |
| `/access/users/{userid}` | `GET` | `User.Modify` or `Sys.Audit` on a group the user belongs to. |
| `/access/users/{userid}` | `DELETE` | `Realm.AllocateUser` on the user's realm and `User.Modify` on the user's group. |
| `/access/users/{userid}/token` | `GET` | The user itself or `User.Modify` on that user's group. |
| `/access/users/{userid}/token/{tokenid}` | `GET`, `DELETE` | The user itself or `User.Modify` on that user's group. |
| `/access/users/{userid}/token/{tokenid}` | `POST` | The user itself or `User.Modify` on that user's group. Creating a token without privilege separation also requires `Realm.AllocateUser` on the user's realm and `Permissions.Modify` on `/`. |
| `/access/users/{userid}/token/{tokenid}` | `PUT` | The user itself or `User.Modify` on that user's group. A token of another user, secret regeneration, or an update that leaves privilege separation disabled also requires `Realm.AllocateUser` on the user's realm and `Permissions.Modify` on `/`. |
| `/access/roles` | `GET` | `user=all`; no privilege is listed. |
| `/access/roles` | `POST` | `Sys.Modify` on `/access`. |
| `/access/roles/{roleid}` | `GET` | `user=all`; no privilege is listed. |
| `/access/roles/{roleid}` | `DELETE` | `Sys.Modify` on `/access`. |
| `/access/acl` | `GET` | The result is restricted to ACL objects the caller has rights to modify. The viewer does not name a specific privilege for this read. |
| `/access/acl` | `PUT` | `Permissions.Modify` on the ACL request's `{path}`. |
| `/access/permissions` | `GET` | A user or token can read its own permissions. Reading another user's or token's permissions requires `Sys.Audit` on `/access`. |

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
