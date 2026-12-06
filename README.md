# Umbrel BTC Security Inspector

**Pubkey Auditor** is a proof-of-concept Umbrel app that finds reused Bitcoin addresses and public keys that have already been revealed on-chain, using your own Mempool instance.

## Status

This is **not in the official Umbrel App Store**. It is a self-published community app store that you add by URL yourself — there is no central directory listing it. It has also **never been installed on real hardware**; it was built and verified on a workstation only.

The repository and container image are public and CI is green. The least-proven step is the community store clone itself, so Method B below (SSH) is the fallback.

## What it checks

Address reuse, public keys published by spending, exposed multisig scripts, the same key reused across addresses, and — optionally — visible Taproot output keys. Funded addresses that need action are listed separately from old addresses that should simply stay retired.

## Supported input

- **Single-sig:** account xpub (`ypub`/`zpub` also accepted)
- **Multisig:** full descriptor containing every cosigner xpub
- Single-sig descriptors, `addr(…)` and individual addresses are also accepted

Seed phrases, private keys and testnet input are rejected.

## Requirements

Umbrel with the **Mempool** app installed, running and fully synced. Mainnet only.

## Install on your Umbrel

Two ways. Method A puts it on your dashboard; Method B runs it over SSH if the store route fails.

**Before either:** install **Mempool** from the App Store and let it finish syncing.

### Method A — community app store

1. Sign in as the owner account.
2. **App Store → ⋮ → Community App Stores**.
3. Paste `https://github.com/reya01/Umbrel_BTC_SECURITY_INSPECTOR` and click **Add**.
4. **Open** the store, click **Pubkey Auditor**, then **Install**.

It appears on your home screen. Open it there.

### Method B — over SSH

```bash
ssh umbrel@umbrel.local
curl -L -o repo.tar.gz https://github.com/reya01/Umbrel_BTC_SECURITY_INSPECTOR/archive/refs/heads/main.tar.gz
tar xzf repo.tar.gz
cd Umbrel_BTC_SECURITY_INSPECTOR-main/pubkey-auditor
docker compose -f docker-compose.local.yml up --build -d
```

Check it started, then tunnel from your computer:

```bash
curl -sS http://127.0.0.1:4095/api/health   # expect {"status":"ok",...}
```

```bash
ssh -L 4095:127.0.0.1:4095 umbrel@umbrel.local
```

Open <http://localhost:4095>.

**Uninstall:** Method A via **App Store → Installed → Uninstall**. Method B with `docker compose -f docker-compose.local.yml down` in that folder, then delete it.

## Run

Open the app (home screen, or <http://localhost:4095> for Method B) and wait for the header to show a block height. That confirms the local Mempool API is reachable. Then paste an xpub or descriptor.

The app reads only. It cannot sign or broadcast.

## Troubleshooting

| Symptom | First thing to try |
| --- | --- |
| “Local mempool unavailable” | Check Mempool is installed, running and synced, then reload |
| Block height never appears | Open Mempool itself and confirm it reports a synced tip |
| Store adds but app never appears | Likely a failed store clone; update umbrelOS or use the local folder install |
| Stale page after an update | Hard reload with `Ctrl`/`Cmd` + `Shift` + `R` |
| Scan appears stuck | Watch the counters; narrow the address type, or lower the gap limit |
| “History could not be checked” | Rescan once Mempool finishes syncing |
| Results vanished | They are memory-only and pruned after one hour or a restart |

Full detail, including local Docker runs, is in [`pubkey-auditor/README.md`](pubkey-auditor/README.md).

This is a proof of concept. We are not open to pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).
