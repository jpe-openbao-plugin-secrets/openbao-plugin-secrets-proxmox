---
type: guide
title: Upgrade the plugin
description: How to change a Proxmox mount to another version of the plugin.
tags: [openbao, proxmox, upgrade]
timestamp: 2027-01-01T00:00:00Z
---

Read the release notes, and check the signature and the file as for an installation. Then give the new program its own file name
in the plugin directory, register it with its version, and point the mount at that version:

```sh
version="v<version>"
install -m 0755 openbao-plugin-secrets-proxmox "<plugin directory>/openbao-plugin-secrets-proxmox-$version"
bao plugin register -sha256="$(sha256sum openbao-plugin-secrets-proxmox | cut -d' ' -f1)" \
  -command="openbao-plugin-secrets-proxmox-$version" -version="$version" secret openbao-plugin-secrets-proxmox
bao secrets tune -plugin-version="$version" proxmox
bao plugin reload -plugin openbao-plugin-secrets-proxmox
bao secrets list -detailed
```

`-version` has to be the version that the program reports, or OpenBao refuses the registration. The mount changes to the new
program with the reload, and the list then shows the same version twice. The configuration, the roles and the leases stay.

With several OpenBao nodes, copy the program to the plugin directory of every node before you register it, and run the reload on
every node. See the OpenBao guide [Upgrading plugins](https://openbao.org/docs/guides/upgrade/plugins/).
