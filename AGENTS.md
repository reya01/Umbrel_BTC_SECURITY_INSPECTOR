# AGENTS.md

For any AI (or human) changing this repository. Read this before writing code, tests, docs or commit
messages.

## Hard rule: never state what you know to be untrue

Accuracy beats confidence, and beats a nicer-sounding sentence. If a claim would need a check you have
not run, either run it or mark it unverified. Say "not tested", "not verified" or "probably" rather
than implying it works.

Never claim any of these without checking that exact thing first:

- that the app is installed, running, or reachable anywhere
- that a container, image, tag, workflow or endpoint exists or responds
- that a scan, migration, backup, restore or upgrade has been exercised
- that a file, link, anchor, command or flag is valid
- that a bug is fixed because tests pass — a green suite is evidence, not proof
- anything about umbrelOS behaviour you have not run on umbrelOS

### Specifically for this project

- **The official Umbrel App Store is not the community flow.** This repo is a self-published community
  store. Do not write "available in the Umbrel App Store" unless a listing actually exists.
- **No central directory exists** for community stores. Users add the URL by hand. Do not imply
  discoverability.
- **Docker is not available in every dev environment.** Do not claim a container was built or run unless
  it was. "CI builds it" and "it starts" are different claims.
- **The repository uses Git's SHA-256 object format.** Older umbrelOS may not clone it. Treat that as
  untested unless someone reports a result either way.
- **Test fixtures are not evidence of real-world behaviour.** A mocked Mempool proves the code path, not
  that a real sync, index or proxy works.

### Wording that keeps docs honest

- Distinguish what the code does from what has been proven to work.
- Put the unverified part next to the claim, not in a distant section.
- When something changes, update the docs in the same commit. A stale doc is an inaccuracy.
- If you correct an earlier claim, say plainly that it was wrong.
- Prefer short, checkable sentences over marketing.

## Hard rules: safety of the tool itself

- Watch-only only. Never ask for, accept or store a seed phrase or private key.
- Never let watch-only input reach disk, logs, error strings or the browser's storage.
- All chain lookups go to the local Mempool API. No third-party or CDN requests, fonts included.
- The app never signs or broadcasts. If that changes, the privacy and safety sections of both READMEs
  and the manifest must change with it.
- Keep the CSP, `no-store`, `nosniff`, `DENY` framing and `no-referrer` headers.
- Fail safe: if history cannot be read, mark the result incomplete and still flag the address.

## Scope

This is a proof of concept. No pull requests, so do not add contributor ceremony. Keep dependencies
pinned, keep tests offline, and do not add a service the Umbrel cannot run.

## Before you call something done

From `pubkey-auditor/`:

1. `ruff check app tests`
2. `PYTHONPATH=app pytest -q tests`
3. For UI changes, render it and look at it
4. Re-read every sentence you just wrote and ask what would prove it wrong
