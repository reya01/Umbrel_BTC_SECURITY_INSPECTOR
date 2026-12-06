# Pubkey Auditor for Umbrel

Find reused Bitcoin addresses and public keys that have been revealed on-chain, using only your own Umbrel and Mempool app.

![Pubkey Auditor screenshot](gallery-1.webp)

## What it checks

- **Address reuse:** an address received more than one transaction output. Reuse links payments and makes later key exposure more likely.
- **Spend-revealed public keys:** P2PKH, P2WPKH and P2SH-P2WPKH reveal their public key when spent. If that address later receives coins, those coins no longer have the protection of a hashed public key.
- **Script exposure:** spending a multisig/script address reveals its redeem or witness script and keys.
- **Sibling key reuse:** the same public key appears under more than one scanned address.
- **Taproot output keys:** Taproot output keys are visible by design. This is reported as information, not as an accidental spend leak. Optional **strict key-hiding mode** marks funded Taproot addresses for a move to a non-Taproot address.
- **Action vs. history:** addresses with a balance are separated from old addresses that should simply stay retired.

Every finding includes plain-English guidance and the underlying address, derivation path, transaction IDs, public keys and UTXOs for people who want the details.

## Privacy and security model

- Watch-only input only. Seed phrases, xprvs and other private keys are rejected.
- No accounts, telemetry, analytics, external APIs, fonts, CDNs or third-party requests.
- The descriptor/xpub is used in memory to derive addresses. It is not written to disk or included in scan results.
- Blockchain lookups go to the Mempool app on your Umbrel through `MEMPOOL_API_URL`.
- The app has no Bitcoin Core, wallet, signing or broadcast access. It cannot move funds.
- Results live in memory and are pruned after one hour. **New scan** deletes the current result immediately.
- Browser responses use a restrictive Content Security Policy and `Cache-Control: no-store`.

**An xpub is sensitive.** Anyone who obtains it can derive your addresses and see your wallet history. Only paste one into software you run and trust. This app cannot detect whether somebody else already has it; if you shared an xpub publicly, consider moving to a new wallet/seed.

## Run locally on your Umbrel (no GitHub required)

You need the **Mempool** app installed and synced. Copy this `pubkey-auditor` folder to your Umbrel, then over SSH:

```bash
cd pubkey-auditor
docker compose -f docker-compose.local.yml up --build -d
```

The local Compose file points to the Mempool port on the Umbrel host and listens only on the Umbrel's loopback interface. From your computer, forward the port over SSH:

```bash
ssh -L 4095:127.0.0.1:4095 umbrel@umbrel.local
```

Then open **http://localhost:4095**. If you prefer LAN access on a trusted network, start it with `BIND_ADDRESS=0.0.0.0` and open `http://umbrel.local:4095`.

To stop it:

```bash
docker compose -f docker-compose.local.yml down
```

This local test container does not use Umbrel's app proxy or authentication. Use it only on your trusted LAN/VPN. The packaged Umbrel app uses Umbrel's normal authenticated app proxy.

## Run on your computer against your Umbrel

```bash
cd pubkey-auditor
MEMPOOL_API_URL=http://umbrel.local:3006/api \
MEMPOOL_WEB_URL=http://umbrel.local:3006 \
docker compose -f docker-compose.local.yml up --build -d
```

Then open http://localhost:4095. Replace `umbrel.local` with your Umbrel's LAN address if needed. The local port is bound to `127.0.0.1` by default; set `BIND_ADDRESS=0.0.0.0` only on a trusted LAN/VPN if you need remote access.

## Test

```bash
cd pubkey-auditor
python3 -m venv .venv
. .venv/bin/activate
pip install -r app/requirements.txt pytest
PYTHONPATH=app pytest -q tests
```

## Install as an Umbrel community app store (after publishing)

1. Push this repository to `https://github.com/reya01/Umbrel_BTC_SECURITY_INSPECTOR`.
2. The included workflow tests the code and publishes `ghcr.io/reya01/pubkey-auditor-umbrel:0.1.0` for amd64 and arm64.
3. In GitHub, make the published container package public if your Umbrel should be able to pull it without registry credentials.
4. On umbrelOS, open **App Store → ⋮ → Community App Stores**, add your repository URL, open the store and install **Pubkey Auditor**.
5. Make sure **Mempool** is installed, running and fully synced before scanning.

The community store ID is `pubkey`; the app ID is `pubkey-auditor`. Both are already correctly prefixed.

## How to interpret results

### “Public key revealed by a spend”

Most Bitcoin addresses are hashes of public keys. Spending reveals the real public key. That is normal and expected once. It becomes a problem when more coins are later sent to the same address, or when the same key is used elsewhere.

If the address still has a balance, move it to a fresh address. If the balance is zero, there is nothing to move; keep the address retired.

### “Address reused” but no key revealed

Multiple payments went to one address, but the key may not be public yet. Move the balance for better privacy and to prevent future exposure.

### “Taproot output key is visible by design”

Taproot puts an x-only output key in the output script from the start. This is not an accidental reveal and does not mean your private key is exposed. A normal key-path spend does not reveal an additional key.

Strict mode is for people whose specific goal is to keep public keys hidden. It recommends moving Taproot funds to a fresh **non-Taproot** address. Moving to another Taproot address would not change the visibility property.

### The gap limit

The scanner stops after the configured number of consecutive unused addresses (20 by default) on each branch. This is the same discovery convention wallets use. It can miss addresses beyond an unusually large gap or addresses used outside the scanned descriptor/type. Raise the gap limit and scan depth for an old or heavily used wallet.

## Limitations

- Mainnet only. Testnet keys and testnet descriptors are rejected.
- Single-address descriptors (`addr(...)`) and bare addresses are supported for a one-address check, but they cannot reveal activity on other wallet addresses.
- Bare keys are assumed to be account-level. Receive `/0/i` and change `/1/i` branches are derived. Use a full descriptor for custom paths.
- `Ypub`/`Zpub` do not identify a multisig quorum, so they require a full multisig descriptor.
- Very large histories are paged up to 500 transactions per address for key-reveal lookup. If history is incomplete, the result says so and fails safe.
- Only the address types/descriptors scanned are covered. An xpub can be used with more than one script type; bare xpub auto mode checks Legacy, Nested SegWit, Native SegWit and Taproot.
- The scan is a point-in-time view of the local Mempool/electrs index. Rescan after sync completes or after moving funds.
- Moving coins has privacy and fee tradeoffs. The app intentionally tells you to use separate fresh addresses rather than consolidate unrelated coins.

## License

MIT. See [LICENSE](LICENSE).