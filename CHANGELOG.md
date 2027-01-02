# Changelog

## [0.1.1](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/compare/v0.1.0...v0.1.1) (2027-01-02)


### Bug Fixes

* **config:** take a new endpoint only with the token secret ([#56](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/56)) ([5445fcb](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/5445fcbc69157e8b40a19924b5bbd7a843d6fcda))

## 0.1.0 (2027-01-01)


### Features

* add multiplexed Proxmox plugin foundation ([#1](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/1)) ([05af8b1](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/05af8b12ad90f8dc157eb2b04c728569cb103ed6))
* **agent:** opencode-qwen run j-f353e5412b70261b ([6e6553f](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/6e6553f404942a6641b2cd67cdbf9df40d366272))
* bring the engine to the common plugin standard ([#50](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/50)) ([ffb754f](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/ffb754f5971322f46810bc38aaaaf56ceb7aaf64))
* issue leased Proxmox API tokens ([8093809](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/8093809fe1a0109a325943c1c51140b2d1907b98))
* issue leased Proxmox API tokens ([f634b02](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/f634b0261bfe4fab267f5c0b5acf23ef74f9f511))
* manage scheduled static Proxmox tokens ([7d53706](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/7d53706db6dedbd6e206002f14e0c19772564bd6))
* report the plugin version to OpenBao ([f4b90e5](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/f4b90e5ba4d0cbbb1a637bea1f2ff5f53eb1fa1b))
* rotate management and static Proxmox tokens ([fb04dfa](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/fb04dfaed986064300b5c358e4a1e5326a0d75e4))
* rotate private Proxmox management tokens ([5d0ba85](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/5d0ba856c886fdf4a147df5fa13e5f82e8e171bb))


### Bug Fixes

* accept structurally valid Proxmox token lists ([8e83441](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/8e8344136aab95a7899f7ccdec6d6518eb6f5c21))
* accept structurally valid PVE user lists ([7a7bd88](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/7a7bd8832aeec27ecdacb30cdc9b5ab3520c1945))
* **ci:** run the merge gate on every result ([#46](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/46)) ([a221668](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/a2216683d7d0c1596b489310f3cb1f76e14285be))
* commit verified token renewal deadlines ([c2df4b0](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/c2df4b091cde8d5d38e9da4147afca505f7ce3b5))
* **deps:** bump Go toolchain to 1.27.3 ([#29](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/29)) ([f5bf9eb](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/f5bf9ebcab6fad652b7abfd5969e7c885eebb0f2))
* **deps:** update golang.org/x/net to v0.60.0 and Go to 1.27.2 ([#12](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/12)) ([818eda0](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/818eda076979f06a14c2c05c10ed4f1a96669f13))
* **deps:** update module github.com/luthermonson/go-proxmox to v0.12.0 ([#37](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/37)) ([34c1279](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/34c12792874a95ee63d9f8c0b44dbd06a6f20b3e))
* **deps:** update the Go toolchain to 1.27.5 and golang.org/x/net to v0.65.0 ([#45](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/issues/45)) ([683e3de](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/683e3de09b4fb14de6f0fca1dfbe5a780990ac1f))
* isolate static role rotation retries ([31196fb](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/31196fbbaa46190139979bd8600251ed48150df1))
* log plugin server errors and tidy modules ([1cbfadb](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/1cbfadbe235aac9b01a031088d9cd4bc0bea22b5))
* reject malformed Proxmox role collections ([94366f2](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/94366f2cf01b3944ee47a68329b4476c96bd6b93))
* reject malformed role collections and expose plugin version ([d15072a](https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-proxmox/commit/d15072a7cfe4ac57bc273d1cc3b11c52f449484f))
