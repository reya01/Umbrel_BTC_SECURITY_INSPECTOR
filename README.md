# Umbrel BTC Security Inspector

**Pubkey Auditor** is a proof-of-concept Umbrel app that finds reused Bitcoin addresses and exposed public keys using your own Mempool instance.

## Supported input

- **Single-sig:** account xpub (ypub/zpub also supported)
- **Multisig:** complete descriptor with every cosigner xpub
- Single-sig descriptors and individual addresses are also supported

## Install

Install Mempool on your Umbrel, then add this repository as a community app store:

```text
https://github.com/reya01/Umbrel_BTC_SECURITY_INSPECTOR
```

See [`pubkey-auditor/README.md`](pubkey-auditor/README.md) for technical details.

This is a proof of concept. We are not open to pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md).
