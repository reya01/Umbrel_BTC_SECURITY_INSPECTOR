# Pubkey Auditor — Umbrel community app store

This repository contains **Pubkey Auditor**, a local, watch-only Bitcoin address-reuse and public-key exposure checker for Umbrel.

- App package and full documentation: [`pubkey-auditor/`](pubkey-auditor/)
- Requires: the Umbrel **Mempool** app
- Privacy: no external services; descriptors/xpubs are never written to disk
- Status: local development, version 0.1.0

## Local use

See [pubkey-auditor/README.md](pubkey-auditor/README.md#run-locally-on-your-umbrel-no-github-required) for no-GitHub instructions.

## Publish later

The repository is already structured as an Umbrel community app store:

```text
umbrel-app-store.yml       # store id: pubkey
pubkey-auditor/
  umbrel-app.yml          # app id: pubkey-auditor
  docker-compose.yml
  Dockerfile
  app/                    # FastAPI backend + local web UI
  tests/
.github/workflows/         # multi-arch GHCR build
```

The package is configured for `ghcr.io/reya01/pubkey-auditor-umbrel`. Follow the publishing steps in the app README to build the image and add this repository as an Umbrel community app store.