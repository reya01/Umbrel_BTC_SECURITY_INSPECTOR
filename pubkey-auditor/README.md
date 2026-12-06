# Pubkey Auditor for Umbrel

Find reused Bitcoin addresses and public keys that have already been revealed on-chain. Everything runs on your own Umbrel against your own Mempool instance.

> **Proof of concept.** Expect rough edges. Not open to pull requests; see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Status

Be aware of exactly what state this is in.

| | |
| --- | --- |
| **Not in the official Umbrel App Store** | It is a self-published *community* app store you add by URL yourself. There is no central directory of community stores and nothing lists this one. |
| **Never installed on real hardware** | Built and verified on a workstation only. No one has completed an install on an actual umbrelOS device. |
| **Public** | Repository and container image are public and pull anonymously. |
| **CI green** | Tests and the multi-architecture image build pass. |
| **Untested path** | The repository uses Git's SHA-256 object format. The GitHub runner's Git handles it; an older umbrelOS build may not. |

If the community store route fails, the [local folder install](#install-without-github-local-folder) avoids the store mechanism entirely.

![Pubkey Auditor screenshot](gallery-1.webp)

## What it checks

- **Address reuse:** an address that received more than one transaction output. Reuse links payments together and makes later key exposure more likely.
- **Spend-revealed public keys:** P2PKH, P2WPKH and P2SH-P2WPKH reveal their public key when spent. If coins arrive afterwards, they no longer have the protection of a hashed public key.
- **Script exposure:** spending a multisig or other script address reveals its redeem or witness script and the keys inside it.
- **Sibling key reuse:** the same public key appears under more than one scanned address.
- **Taproot output keys:** Taproot output keys are visible by design. This is reported as information, not as an accidental spend leak.
- **Strict key-hiding mode (optional):** additionally marks funded Taproot addresses for a move to a non-Taproot address.
- **Action vs. history:** funded addresses that need action are separated from old addresses that should simply stay retired.

Every finding includes plain-English guidance plus the address, derivation path, revealing transaction IDs, public keys and UTXOs.

## Supported input

| Mode | Input | Notes |
| --- | --- | --- |
| Single-sig | Account-level `xpub` | Scans Legacy, Nested SegWit, Native SegWit and Taproot by default |
| Single-sig | Account-level `ypub` / `zpub` | Selects Nested SegWit or Native SegWit respectively |
| Multisig | Full descriptor, e.g. `wsh(sortedmulti(2,…))` | Every cosigner xpub must be present |
| Any | Single-sig descriptor | Uses its script type and derivation path |
| Any | Address or `addr(…)` | Checks that one address only |

Bare extended keys are treated as account-level: receive `/0/i` and change `/1/i` are derived. Auto mode checks all four common single-sig script types because an xpub does not say which one a wallet uses.

`Ypub`/`Zpub` bare keys are rejected because they do not state a multisig quorum; paste the full descriptor instead.

### Rejected input

- Seed phrases (12–24 words)
- `xprv`/`yprv`/`zprv`/`tprv` and other private extended keys
- WIF private keys
- Testnet keys and testnet descriptors (mainnet only)

## Requirements

- A working Umbrel with the **Mempool** app installed, running and **fully synced**
- For the packaged app: umbrelOS with access to the owner account, and a Git new enough to clone SHA-256 repositories
- For local Docker runs: Docker with Compose on the machine you run it on

The app never needs Bitcoin Core credentials, a wallet, or a signing device.

## Install on your Umbrel (community app store)

This is **not** in the official Umbrel App Store. You install it by adding this repository as a community app store, which umbrelOS supports for exactly this purpose.

1. Open the **App Store** from the Umbrel dock.
2. Click the **⋮** menu in the top-right and choose **Community App Stores**.
3. Paste this URL and click **Add**:

   ```text
   https://github.com/reya01/Umbrel_BTC_SECURITY_INSPECTOR
   ```

4. Open the store and install **Pubkey Auditor**.
5. Install **Mempool** as well if it is not already installed, and let it finish syncing.

Only the Umbrel owner account can add stores and install apps. Umbrel pulls the public multi-architecture image from GitHub Container Registry.

If adding the store fails, scroll to [The app will not install](#the-app-will-not-install) or use the local folder install below.

### Install without GitHub (local folder)

Copy the `pubkey-auditor` folder to your Umbrel, then over SSH:

```bash
cd pubkey-auditor
docker compose -f docker-compose.local.yml up --build -d
```

The local file listens only on the Umbrel's loopback interface. Forward the port from your computer:

```bash
ssh -L 4095:127.0.0.1:4095 umbrel@umbrel.local
```

Then open <http://localhost:4095>. To stop it, run `docker compose -f docker-compose.local.yml down`.

This path bypasses Umbrel's app proxy and authentication, so use it only on a trusted LAN or over SSH. The packaged app uses Umbrel's normal authenticated proxy.

## Run it

### From Umbrel

Open **Pubkey Auditor** from the Umbrel home screen. The header shows the local block height when the Mempool API answers, or **Local mempool unavailable** when it does not.

### From your computer against your Umbrel

```bash
cd pubkey-auditor
MEMPOOL_API_URL=http://umbrel.local:3006/api \
MEMPOOL_WEB_URL=http://umbrel.local:3006 \
docker compose -f docker-compose.local.yml up --build -d
```

Open <http://localhost:4095>. Replace `umbrel.local` with your Umbrel's LAN address if needed. The published port binds to `127.0.0.1` by default; set `BIND_ADDRESS=0.0.0.0` on a trusted network if you need remote access.

## Use it

1. Wait until the header reports a block height. That confirms the local Mempool API is reachable.
2. Paste a single-sig xpub or a multisig descriptor.
3. Leave the defaults (gap limit 20, scan depth 1000) unless you have an old, heavily used wallet. See [Scan options](#scan-options).
4. Press **Check my addresses**.
5. Work down the **Addresses with funds to move** list. Start with the top item.
6. Create each new address with your wallet's **Receive** button, send the full balance, and wait for confirmation.
7. Press **New scan** and run the audit again to confirm.

The scan only reads. It cannot sign or broadcast, so nothing changes on-chain until you send from your own wallet.

### Scan options

| Option | Default | Purpose |
| --- | --- | --- |
| Gap limit | 20 | Stop after this many consecutive unused addresses per branch. Matches normal wallet discovery. |
| Maximum index per branch | 1000 | Hard ceiling so a huge wallet cannot scan forever. |
| Scan change addresses for bare xpubs | on | Turn off for a receive-only check. |
| Strict key-hiding mode | off | Also flag funded Taproot addresses as needing a move. |

## Troubleshooting

### “Local mempool unavailable”

The app cannot reach the Mempool API.

- Confirm **Mempool** is installed and its container is running.
- Open Mempool from Umbrel and check that it reports a synced chain tip.
- Restart Mempool, then reload Pubkey Auditor.
- If you run the local Compose file, confirm `MEMPOOL_API_URL` points at a reachable host and port. A container cannot reach `127.0.0.1` on the host.
- A fresh install with a very young mempool/electrs index may return 404s until indexing catches up. Wait and retry.

### The page loads but the block height never appears

The health check and the connection banner call the local API on load. If Umbrel's proxy is up but Mempool is not, the banner stays on **Local mempool unavailable**. Check the Mempool container logs from the Umbrel app page.

### The app will not install

This is the least-proven part of the project.

- Only the owner account can add a community store.
- Confirm the URL is exactly `https://github.com/reya01/Umbrel_BTC_SECURITY_INSPECTOR` — the repository root, not a subfolder and not a release page.
- The repository and image are public; if you forked the store, make the fork and its GHCR package public too.
- If the store adds but the app never appears, the store clone most likely failed. This repository uses Git's SHA-256 object format; an older umbrelOS build may not clone it. Update umbrelOS, or skip the store and use the local folder install above.

### The app opens but shows a stale page

Reload with `Ctrl`/`Cmd` + `Shift` + `R`. The app serves `Cache-Control: no-store`, but a proxy or browser cache can still hold older JavaScript.

### A scan appears stuck

Long scans are slow by design: every derived address is a separate local API call.

- Watch the counters. Progress updates every poll while the scan runs.
- Wide auto-mode xpub scans derive four script types across two branches. Narrow it with the **Bare xpub address type** selector.
- Lower the gap limit or scan depth for a quick check.
- A scan that hits the depth limit says so in the results; raise the depth and rescan.

### “Some transaction history could not be checked”

Mempool did not return the spend history within the paging limit. The result is conservative: the address is still flagged. Rescan after Mempool finishes syncing, or check the address directly in your Mempool instance.

### The scan returns nothing

- Confirm the wallet actually received coins on the searched script type.
- For a bare xpub, auto mode covers all four common types, but a custom derivation path still needs a descriptor.
- Raise the gap limit for a wallet that skipped addresses.
- Make sure the wallet is mainnet.

### Wrong or missing address type

An xpub does not declare its script type. Pick the type explicitly instead of relying on auto mode. For anything with a custom path, paste the descriptor.

### A descriptor is rejected

- The checksum must be present and correct if you include one; regenerate it from your wallet rather than editing the text.
- Multisig descriptors must include every cosigner key and a quorum such as `sortedmulti(2,…)`.
- Single-sig input should normally be the account xpub; if a single-sig descriptor fails, fall back to the xpub.
- `addr(…)` and bare addresses are checked as a single address only.

### The port is already in use

The packaged app always uses port `4095` because the manifest fixes it. For the local Compose file, pick another host port:

```bash
APP_PORT=5000 docker compose -f docker-compose.local.yml up --build -d
```

Then open <http://localhost:5000>. Forward that port if you are tunnelling over SSH.

### Container health check failing

```bash
docker compose -f docker-compose.local.yml logs --tail 100 web
```

The health check calls `/api/health` inside the container. A failing check usually means the process crashed at import time. Rebuild with `--build` and check that `app/requirements.txt` installed cleanly.

### Results disappeared

They are in memory only. Results are pruned after one hour, when more than 12 scans are kept, on restart, and immediately when you press **New scan**. Rescan to get them back.

## Privacy and security model

- Watch-only input only. Private keys and seed phrases are rejected.
- No accounts, telemetry, analytics, external APIs, fonts, CDNs or third-party requests.
- The xpub/descriptor stays in memory to derive addresses. It is not written to disk and is not included in scan results.
- Blockchain lookups go through `MEMPOOL_API_URL` to the Mempool app on your Umbrel.
- No Bitcoin Core, wallet, signing or broadcast access. The app cannot move funds.
- Results are held in memory and pruned as described above.
- Responses use a restrictive Content Security Policy, `Cache-Control: no-store`, `nosniff`, `DENY` framing and `no-referrer`.

**An xpub is sensitive.** Anyone who has it can derive your addresses and see your history. The app cannot tell whether someone else already has it. If you published one, consider moving to a new wallet and seed.

## How to read the results

### “Public key revealed by a spend”

The spend published the public key behind the address. That is normal for a first spend and is exactly why an address should not be reused. If a balance remains, move it; if the balance is zero, keep the address retired.

### “Address reused” without a revealed key

Several payments landed on one address. Move the balance for privacy and to avoid future exposure.

### “Taproot output key is visible by design”

Taproot puts an x-only output key directly in the output script from the moment it is funded. That is not an accidental reveal and does not expose your private key. A normal key-path spend does not publish an extra key; a script-path spend can additionally reveal keys used in that script, and only then is it flagged.

Strict mode moves Taproot funds to a fresh non-Taproot address. Moving to another Taproot address changes nothing about visibility.

### History entries

Zero-balance findings. Nothing to move, but never send to them again.

## Limitations

- **Mainnet only.** Testnet keys, testnet descriptors and `tb1` addresses are rejected.
- **Point in time.** Results reflect the local Mempool/electrs index when the scan ran. Rescan after sync or after moving funds.
- **Discovery gaps.** The scanner stops at the gap limit, so addresses beyond an unusually large gap are missed until you raise it.
- **Custom paths need a descriptor.** A bare key only covers standard `/0/i` and `/1/i` account paths.
- **Fixed-address checks are shallow.** `addr(…)` and bare addresses cannot show the rest of the wallet.
- **Paging cap.** Spend history is paged to at most 500 transactions per address; beyond that, the result is marked incomplete and fails safe.
- **Covered scripts only.** Only the script types or descriptor scanned are checked.
- **Moving is not erasing.** Old history stays public; a move protects the coins at a new key.
- **Bare key mode is noisy.** Auto mode can produce findings on script types the wallet does not actually use.

## Development

```bash
cd pubkey-auditor
python3 -m venv .venv
. .venv/bin/activate
pip install -r app/requirements.txt pytest ruff
PYTHONPATH=app pytest -q tests
ruff check app tests
```

The suite covers descriptor parsing, exposure extraction, scan classification, API headers and Mempool retries, and runs offline.

## License

MIT. See [LICENSE](LICENSE).
