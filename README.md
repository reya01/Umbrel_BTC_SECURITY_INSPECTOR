# Umbrel BTC Security Inspector

**Pubkey Auditor** is a proof-of-concept Umbrel app that finds reused Bitcoin addresses and public keys that have already been revealed on-chain, using your own Mempool instance.

## What it checks

Address reuse, public keys published by spending, exposed multisig scripts, the same key reused across addresses, and — optionally — visible Taproot output keys. Funded addresses that need action are listed separately from old addresses that should simply stay retired.

## Supported input

- **Single-sig:** account xpub (`ypub`/`zpub` also accepted)
- **Multisig:** full descriptor containing every cosigner xpub
- Single-sig descriptors, `addr(…)` and individual addresses are also accepted

Seed phrases, private keys and testnet input are rejected.

## Requirements

Umbrel with the **Mempool** app installed, running and fully synced. Mainnet only.

## Install

1. Open the **App Store** and choose **⋮ → Community App Stores**.
2. Add `https://github.com/reya01/Umbrel_BTC_SECURITY_INSPECTOR`.
3. Install **Pubkey Auditor** from that store.

Only the Umbrel owner account can add stores.

## Run

Open **Pubkey Auditor** from the Umbrel home screen. Wait for the header to show a block height, which confirms the local Mempool API is reachable, then paste an xpub or descriptor.

The app reads only. It cannot sign or broadcast.

## Troubleshooting

| Symptom | First thing to try |
| --- | --- |
| “Local mempool unavailable” | Check Mempool is installed, running and synced, then reload |
| Block height never appears | Open Mempool itself and confirm it reports a synced tip |
| App will not install | Add the exact repository root URL as the owner account; confirm the GHCR package is public |
| Stale page after an update | Hard reload with `Ctrl`/`Cmd` + `Shift` + `R` |
| Scan appears stuck | Watch the counters; narrow the address type, or lower the gap limit |
| “History could not be checked” | Rescan once Mempool finishes syncing |
| Results vanished | They are memory-only and pruned after one hour or a restart |

Full detail, including local Docker runs, is in [`pubkey-auditor/README.md`](pubkey-auditor/README.md).

This is a proof of concept. We are not open to pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md).
