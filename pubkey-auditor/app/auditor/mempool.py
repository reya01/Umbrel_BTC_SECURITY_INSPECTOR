"""Minimal, local-only client for the mempool/Esplora REST API."""
from __future__ import annotations

import os
import time
from typing import Any, Self
from urllib.parse import urlparse

import httpx


class MempoolError(RuntimeError):
    pass


class MempoolClient:
    def __init__(
        self,
        base_url: str | None = None,
        timeout: float = 30.0,
        max_retries: int = 3,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or os.environ.get("MEMPOOL_API_URL") or "http://mempool_web_1:3006/api").rstrip("/")
        parsed = urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise MempoolError("MEMPOOL_API_URL must be a valid HTTP(S) URL")
        if parsed.username or parsed.password:
            raise MempoolError("MEMPOOL_API_URL must not contain credentials")
        self.timeout = timeout
        self.max_retries = max_retries
        self._transport = transport
        self._client = self._new_client()

    def _new_client(self) -> httpx.Client:
        return httpx.Client(
            timeout=httpx.Timeout(self.timeout, connect=min(10.0, self.timeout)),
            follow_redirects=False,
            trust_env=False,  # Do not send wallet lookups through ambient proxies.
            headers={"Accept": "application/json", "User-Agent": "pubkey-auditor/0.1 (local Umbrel app)"},
            transport=self._transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _get(self, path: str, expect_json: bool = True) -> Any:
        if not path.startswith("/"):
            path = "/" + path
        url = self.base_url + path
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = self._client.get(url)
                if response.status_code == 404:
                    raise MempoolError("The local mempool API returned 404 for a request")
                if response.status_code == 429 or response.status_code >= 500:
                    if attempt < self.max_retries:
                        time.sleep(0.35 * (2**attempt))
                        continue
                    raise MempoolError(f"Local mempool API error (HTTP {response.status_code})")
                if response.status_code != 200:
                    raise MempoolError(f"Local mempool API error (HTTP {response.status_code})")
                if not expect_json:
                    return response.text.strip()
                return response.json()
            except MempoolError:
                raise
            except (httpx.HTTPError, ValueError) as exc:
                last_error = exc
                if attempt < self.max_retries:
                    time.sleep(0.35 * (2**attempt))
                    continue
        raise MempoolError(
            "Could not reach your Umbrel mempool app. Make sure Mempool is installed, synced and running."
        ) from last_error

    def tip_height(self) -> int:
        value = self._get("/blocks/tip/height", expect_json=False)
        try:
            return int(value)
        except (TypeError, ValueError) as exc:
            raise MempoolError("The local mempool API returned an invalid block height") from exc

    def address(self, address: str) -> dict[str, Any]:
        return self._get(f"/address/{address}")

    def address_utxos(self, address: str) -> list[dict[str, Any]]:
        result = self._get(f"/address/{address}/utxo")
        if not isinstance(result, list):
            raise MempoolError("The local mempool API returned invalid UTXO data")
        return result

    def address_transactions(self, address: str) -> list[dict[str, Any]]:
        result = self._get(f"/address/{address}/txs")
        if not isinstance(result, list):
            raise MempoolError("The local mempool API returned invalid transaction data")
        return result

    def address_transactions_chain(self, address: str, last_seen_txid: str) -> list[dict[str, Any]]:
        result = self._get(f"/address/{address}/txs/chain/{last_seen_txid}")
        if not isinstance(result, list):
            raise MempoolError("The local mempool API returned invalid transaction data")
        return result

    def transaction(self, txid: str) -> dict[str, Any]:
        return self._get(f"/tx/{txid}")