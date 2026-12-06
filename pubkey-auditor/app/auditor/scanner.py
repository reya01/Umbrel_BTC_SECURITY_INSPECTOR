"""Wallet scan orchestration and beginner-facing findings."""
from __future__ import annotations

import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from embit import script as embit_script
from embit.descriptor import Descriptor

from . import exposure
from .descriptors import (
    ADDRESS_TYPES,
    KeyMaterial,
    branch_labels,
    descriptor_from_plan,
    parse_watch_only,
    pubkeys_for_derived,
)
from .mempool import MempoolClient, MempoolError


@dataclass
class ScanOptions:
    gap_limit: int = 20
    max_index: int = 1000
    include_change: bool = True
    bare_type: str = "auto"
    strict_key_hiding: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanOptions:
        try:
            gap_limit = int(data.get("gap_limit", 20))
            max_index = int(data.get("max_index", 1000))
        except (TypeError, ValueError) as exc:
            raise ValueError("Gap limit and scan depth must be whole numbers") from exc
        if not 1 <= gap_limit <= 100:
            raise ValueError("Gap limit must be between 1 and 100")
        if not 20 <= max_index <= 10_000:
            raise ValueError("Scan depth must be between 20 and 10,000")
        bare_type = str(data.get("bare_type", "auto"))
        if bare_type not in ADDRESS_TYPES:
            raise ValueError("Unknown address type")
        return cls(
            gap_limit=gap_limit,
            max_index=max_index,
            include_change=bool(data.get("include_change", True)),
            bare_type=bare_type,
            strict_key_hiding=bool(data.get("strict_key_hiding", False)),
        )


@dataclass
class ScanJob:
    id: str
    created_at: float = field(default_factory=time.time)
    status: str = "queued"
    phase: str = "Preparing scan"
    checked: int = 0
    used: int = 0
    current_set: str = ""
    result: dict[str, Any] | None = None
    error: str | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def update(self, **changes: Any) -> None:
        with self._lock:
            for key, value in changes.items():
                setattr(self, key, value)

    def public(self) -> dict[str, Any]:
        with self._lock:
            return {
                "id": self.id,
                "status": self.status,
                "phase": self.phase,
                "checked": self.checked,
                "used": self.used,
                "current_set": self.current_set,
                "created_at": datetime.fromtimestamp(self.created_at, UTC).isoformat(),
                "result": self.result,
                "error": self.error,
            }


class ScanManager:
    def __init__(self, max_jobs: int = 12) -> None:
        self.max_jobs = max_jobs
        self.jobs: dict[str, ScanJob] = {}
        self.lock = threading.Lock()

    def create(self, value: str, options: ScanOptions) -> ScanJob:
        # Parse before creating a job so input errors are immediate.
        plans = parse_watch_only(value, options.bare_type)
        job = ScanJob(id=uuid.uuid4().hex)
        with self.lock:
            self._prune_locked()
            self.jobs[job.id] = job
        thread = threading.Thread(target=self._run_safely, args=(job, plans, options), daemon=True)
        thread.start()
        return job

    def get(self, job_id: str) -> ScanJob | None:
        with self.lock:
            self._prune_locked()
            return self.jobs.get(job_id)

    def delete(self, job_id: str) -> bool:
        with self.lock:
            return self.jobs.pop(job_id, None) is not None

    def _prune_locked(self) -> None:
        cutoff = time.time() - 3600
        expired = [key for key, job in self.jobs.items() if job.created_at < cutoff]
        for key in expired:
            self.jobs.pop(key, None)
        if len(self.jobs) > self.max_jobs:
            oldest = sorted(self.jobs.values(), key=lambda item: item.created_at)
            for job in oldest[: len(self.jobs) - self.max_jobs]:
                self.jobs.pop(job.id, None)

    def _run_safely(self, job: ScanJob, plans: list[KeyMaterial], options: ScanOptions) -> None:
        try:
            job.update(status="running", phase="Connecting to your local mempool")
            result = run_scan(job, plans, options)
            job.update(status="complete", phase="Audit complete", result=result)
        except Exception as exc:  # noqa: BLE001 - report scan failures safely
            message = str(exc).strip() or exc.__class__.__name__
            # Never reflect a descriptor or xpub in an error.
            message = re.sub(
                r"(?:xpub|xprv|ypub|zpub|Ypub|Zpub)[1-9A-HJ-NP-Za-km-z]+",
                "[extended key]",
                message,
            )
            job.update(status="error", phase="Scan stopped", error=message[:500])


def run_scan(job: ScanJob, plans: list[KeyMaterial], options: ScanOptions) -> dict[str, Any]:
    started = time.time()
    exposures: list[exposure.AddressExposure] = []
    warnings: list[str] = []
    checked_addresses: set[str] = set()
    limit_reached = False
    sets: list[dict[str, str]] = []

    with MempoolClient() as client:
        tip_height = client.tip_height()
        for plan in plans:
            for warning in plan.warnings:
                if warning not in warnings:
                    warnings.append(warning)
            if plan.fixed_address:
                sets.append({"type": plan.script_label, "mode": "address"})
                entry, is_new = _inspect_fixed_address(
                    client, plan.fixed_address, plan, checked_addresses
                )
                if is_new:
                    _record_progress(job, entry)
                if is_new and entry.used:
                    exposures.append(entry)
                continue
            desc = descriptor_from_plan(plan)
            branches = branch_labels(desc)
            wildcard = any(key.is_wildcard for key in desc.keys)
            if plan.source_kind == "descriptor":
                sets.append({"type": plan.script_label, "mode": "descriptor"})
            else:
                sets.append({"type": plan.script_label, "mode": "xpub"})

            for branch_arg, branch_path, role in branches:
                if plan.source_kind == "xpub" and not options.include_change and role == "change":
                    continue
                if not wildcard:
                    derived = desc.derive(0, branch_index=branch_arg)
                    entry, is_new = _inspect_address(
                        client,
                        derived,
                        plan,
                        branch_path or "fixed",
                        branch_arg,
                        0,
                        role,
                        checked_addresses,
                    )
                    if is_new:
                        _record_progress(job, entry)
                    if is_new and entry.used:
                        exposures.append(entry)
                    continue

                unused_run = 0
                index = 0
                while index < options.max_index:
                    derived = desc.derive(index, branch_index=branch_arg)
                    entry, is_new = _inspect_address(
                        client,
                        derived,
                        plan,
                        branch_path,
                        branch_arg,
                        index,
                        role,
                        checked_addresses,
                    )
                    if is_new:
                        _record_progress(job, entry)
                    if entry.used:
                        if is_new:
                            exposures.append(entry)
                        unused_run = 0
                    else:
                        unused_run += 1
                    index += 1
                    if unused_run >= options.gap_limit:
                        break
                if index >= options.max_index and unused_run < options.gap_limit:
                    limit_reached = True
                    warnings.append(
                        f"The {plan.script_label} {role} scan reached the {options.max_index}-address "
                        "depth limit before finding a full gap of unused addresses. Increase scan depth and rescan."
                    )

        job.update(phase="Checking transaction history for revealed keys")
        _enrich_with_spends(client, exposures, job)
        sibling_links = exposure.find_sibling_exposures(exposures)
        if sibling_links:
            warnings.append(
                "At least one public key appears under more than one address. The linked addresses are marked below."
            )

        for entry in exposures:
            if options.strict_key_hiding and entry.script_type == "p2tr" and entry.funded_count > 0:
                if not entry.key_exposed:
                    entry.key_exposed = True
                    entry.exposure_kind = "output"
                if entry.taproot_output_key and entry.taproot_output_key not in entry.exposed_pubkeys:
                    entry.exposed_pubkeys.append(entry.taproot_output_key)
            if entry.balance > 0:
                try:
                    entry.utxos = client.address_utxos(entry.address)
                except MempoolError:
                    # The balance and exposure finding are still valid; only
                    # the optional outpoint breakdown is unavailable.
                    entry.utxos = []
            _finalize_findings(entry)

    reused_count = sum(1 for entry in exposures if entry.reused)
    exposed_count = sum(1 for entry in exposures if entry.key_exposed)
    output_key_count = sum(
        1 for entry in exposures if entry.script_type == "p2tr" and entry.funded_count > 0
    )
    actionable = [entry for entry in exposures if entry.needs_move]
    actionable.sort(key=lambda item: (-item.action_priority, -item.balance, item.address))
    historical = [entry for entry in exposures if not entry.needs_move and entry.findings]
    historical.sort(key=lambda item: (not item.key_exposed, not item.reused, item.address))

    total_balance = sum(max(0, entry.balance) for entry in exposures)
    action_balance = sum(max(0, entry.balance) for entry in actionable)
    exposed_balance = sum(max(0, entry.balance) for entry in actionable if entry.move_reason == "exposed_key")

    return {
        "network": "mainnet",
        "tip_height": tip_height,
        "duration_seconds": round(time.time() - started, 2),
        "script_sets": sets,
        "scanned_addresses": len(checked_addresses),
        "used_addresses": len({entry.address for entry in exposures}),
        "unused_addresses": len(checked_addresses) - len({entry.address for entry in exposures}),
        "total_balance": total_balance,
        "reused_count": reused_count,
        "exposed_count": exposed_count,
        "taproot_output_key_count": output_key_count,
        "action_count": len(actionable),
        "action_balance": action_balance,
        "exposed_balance": exposed_balance,
        "historical_count": len(historical),
        "limit_reached": limit_reached,
        "warnings": warnings,
        "actionable": [_serialize_exposure(entry, actionable=True) for entry in actionable],
        "historical": [_serialize_exposure(entry, actionable=False) for entry in historical],
        "mempool_web_url": os.environ.get("MEMPOOL_WEB_URL", "").rstrip("/"),
        "safety": {
            "private_keys_requested": False,
            "descriptor_stored": False,
            "external_services_used": False,
        },
    }


def _inspect_address(
    client: MempoolClient,
    derived: Descriptor,
    plan: KeyMaterial,
    branch_path: str,
    branch_arg: int,
    index: int,
    role: str,
    checked_addresses: set[str],
) -> tuple[exposure.AddressExposure, bool]:
    address = derived.address()
    script_type = _script_type(derived)
    path = (
        branch_path
        if branch_path == "fixed"
        else f"{branch_path}/{index}" if branch_path else str(index)
    )
    taproot_output_key = ""
    if derived.taproot:
        try:
            taproot_output_key = derived.script_pubkey().data[2:].hex()
        except Exception:  # noqa: BLE001, S110 - nonessential display metadata
            pass
    return _query_exposure(
        client,
        address,
        plan,
        path,
        branch_arg,
        index,
        role,
        script_type,
        pubkeys_for_derived(derived),
        taproot_output_key,
        checked_addresses,
    )


def _inspect_fixed_address(
    client: MempoolClient,
    address: str,
    plan: KeyMaterial,
    checked_addresses: set[str],
) -> tuple[exposure.AddressExposure, bool]:
    address_script = embit_script.Script.from_address(address)
    script_type = address_script.script_type() or "unknown"
    taproot_output_key = address_script.data[2:].hex() if script_type == "p2tr" else ""
    return _query_exposure(
        client,
        address,
        plan,
        "fixed",
        0,
        0,
        "addresses",
        script_type,
        [],
        taproot_output_key,
        checked_addresses,
    )


def _query_exposure(
    client: MempoolClient,
    address: str,
    plan: KeyMaterial,
    path: str,
    branch_arg: int,
    index: int,
    role: str,
    script_type: str,
    derived_pubkeys: list[str],
    taproot_output_key: str,
    checked_addresses: set[str],
) -> tuple[exposure.AddressExposure, bool]:
    info = client.address(address)
    chain = info.get("chain_stats") or {}
    mempool = info.get("mempool_stats") or {}
    chain_funded = int(chain.get("funded_txo_count") or 0)
    chain_spent = int(chain.get("spent_txo_count") or 0)
    chain_tx_count = int(chain.get("tx_count") or 0)
    mempool_funded = int(mempool.get("funded_txo_count") or 0)
    mempool_spent = int(mempool.get("spent_txo_count") or 0)
    confirmed_balance = int(chain.get("funded_txo_sum") or 0) - int(chain.get("spent_txo_sum") or 0)
    mempool_balance = int(mempool.get("funded_txo_sum") or 0) - int(mempool.get("spent_txo_sum") or 0)
    entry = exposure.AddressExposure(
        address=address,
        path=path,
        role=role,
        script_type=script_type,
        script_label=plan.script_label,
        branch_index=branch_arg,
        address_index=index,
        balance=confirmed_balance + mempool_balance,
        confirmed_balance=confirmed_balance,
        mempool_balance=mempool_balance,
        funded_count=chain_funded + mempool_funded,
        spent_count=chain_spent + mempool_spent,
        tx_count=chain_tx_count,
        mempool_funded_count=mempool_funded,
        mempool_spent_count=mempool_spent,
        reused=(chain_funded + mempool_funded) > 1,
        derived_pubkeys=derived_pubkeys,
        taproot_output_key=taproot_output_key,
    )
    is_new = address not in checked_addresses
    if is_new:
        checked_addresses.add(address)
    return entry, is_new


def _record_progress(job: ScanJob, entry: exposure.AddressExposure) -> None:
    job.update(
        checked=job.checked + 1,
        used=job.used + (1 if entry.used else 0),
        phase="Deriving addresses and reading local blockchain data",
        current_set=entry.script_label,
    )


def _script_type(derived: Descriptor) -> str:
    if derived.taproot:
        return "p2tr"
    if derived.wsh and derived.sh:
        return "p2sh-p2wsh"
    if derived.wsh:
        return "p2wsh"
    if derived.wpkh and derived.sh:
        return "p2sh-p2wpkh"
    if derived.wpkh:
        return "p2wpkh"
    if derived.sh:
        return "p2sh"
    if derived.miniscript:
        return "p2pk"
    return "p2pkh"


def _enrich_with_spends(
    client: MempoolClient, exposures: list[exposure.AddressExposure], job: ScanJob
) -> None:
    candidates = [entry for entry in exposures if entry.spent_count > 0]
    for number, entry in enumerate(candidates, 1):
        job.update(
            phase=f"Checking spend history ({number}/{len(candidates)})",
            current_set=entry.script_label,
        )
        spends: list[tuple[dict[str, Any], exposure.SpendEvidence]] = []
        try:
            transactions = client.address_transactions(entry.address)
            spends = exposure.find_address_spends(entry.address, transactions)
            page_count = 1
            while not spends and len(transactions) >= 25 and page_count < 20:
                last_txid = transactions[-1].get("txid")
                if not last_txid:
                    break
                transactions = client.address_transactions_chain(entry.address, last_txid)
                if not transactions:
                    break
                spends = exposure.find_address_spends(entry.address, transactions)
                page_count += 1
            if len(transactions) >= 25 and page_count >= 20 and not spends:
                entry.history_complete = False
        except MempoolError:
            entry.history_complete = False

        if spends:
            key_exposed, txids, pubkeys, kind = exposure.classify_spend(
                entry.script_type, entry.derived_pubkeys, spends
            )
            entry.key_exposed = key_exposed
            entry.exposure_txids = txids
            entry.exposed_pubkeys = pubkeys
            entry.exposure_kind = kind
        elif entry.spent_count > 0 and entry.script_type in {
            "p2pkh",
            "p2wpkh",
            "p2sh-p2wpkh",
            "p2wsh",
            "p2sh-p2wsh",
            "p2sh",
            "p2pk",
        }:
            # The address endpoint reports a spend even if a pruned/indexed
            # backend could not return the exact transaction.  These script
            # types reveal keys or scripts on spend, so fail safe.
            entry.key_exposed = True
            entry.exposure_kind = "spend" if entry.script_type in {"p2pkh", "p2wpkh", "p2sh-p2wpkh"} else "script"
            entry.exposed_pubkeys = list(entry.derived_pubkeys)
            entry.history_complete = False


def _finalize_findings(entry: exposure.AddressExposure) -> None:
    if entry.key_exposed:
        if entry.exposure_kind == "output":
            title = "Public output key is visible"
            detail = (
                "This address type places a public key directly in the output script. "
                "Strict key-hiding mode is on, so the balance is marked for a move to a fresh non-Taproot address."
            )
        elif entry.exposure_kind == "sibling":
            title = "This key was revealed by another address"
            detail = (
                "A public key used by this address was revealed when a different address was spent. "
                "Reusing the same key under another address removes the protection of the address hash."
            )
        elif entry.exposure_kind == "script":
            title = "Spending revealed this address's script and public keys"
            detail = (
                "The spend revealed the redeem/witness script and the public keys it uses. "
                "Do not send new coins to this address."
            )
        else:
            title = "Public key revealed by a spend"
            detail = (
                "A transaction spending from this address published its public key. "
                "That is normal for the first spend, but it means this address must never be reused."
            )
        if entry.balance > 0:
            detail += " Coins are still assigned to this address, so move them to a fresh address."
        entry.add_finding("public-key-exposed", "critical" if entry.balance > 0 else "warning", title, detail)

    if entry.reused:
        if entry.balance > 0:
            detail = (
                f"This address received coins {entry.funded_count} times. Address reuse links your payments "
                "together and increases exposure when the address is spent. Move the remaining balance to a fresh address."
            )
        else:
            detail = (
                f"This address received coins {entry.funded_count} times. It has no balance now, but do not use it again."
            )
        entry.add_finding(
            "address-reused",
            "warning" if entry.balance > 0 else "info",
            "Address reused",
            detail,
        )

    if entry.script_type == "p2tr" and entry.funded_count > 0:
        entry.add_finding(
            "taproot-output-key",
            "info",
            "Taproot output key is visible by design",
            "Taproot places an x-only output key directly in the address script. This is not a spend leak and "
            "moving coins cannot hide that key. Avoiding address reuse is still important for privacy.",
        )

    if not entry.history_complete:
        entry.add_finding(
            "history-incomplete",
            "warning",
            "Some transaction history could not be checked",
            "The local mempool did not return a complete spend history for this address. The result is conservative; "
            "rescan after mempool/electrs has finished syncing.",
        )

    if entry.balance > 0 and entry.key_exposed:
        entry.needs_move = True
        entry.move_reason = "exposed_key"
        entry.action_priority = 100
    elif entry.balance > 0 and entry.reused:
        entry.needs_move = True
        entry.move_reason = "reused"
        entry.action_priority = 50


def _serialize_exposure(entry: exposure.AddressExposure, actionable: bool) -> dict[str, Any]:
    balance_btc = entry.balance / 100_000_000
    return {
        "address": entry.address,
        "path": entry.path,
        "role": entry.role,
        "script_type": entry.script_type,
        "script_label": entry.script_label,
        "balance": entry.balance,
        "balance_btc": f"{balance_btc:.8f}",
        "confirmed_balance": entry.confirmed_balance,
        "mempool_balance": entry.mempool_balance,
        "funded_count": entry.funded_count,
        "spent_count": entry.spent_count,
        "reused": entry.reused,
        "key_exposed": entry.key_exposed,
        "exposure_kind": entry.exposure_kind,
        "exposure_txids": entry.exposure_txids,
        "exposed_pubkeys": entry.exposed_pubkeys,
        "taproot_output_key": entry.taproot_output_key,
        "history_complete": entry.history_complete,
        "findings": entry.findings,
        "needs_move": entry.needs_move,
        "move_reason": entry.move_reason,
        "action": _action_text(entry) if actionable else "",
        "utxos": entry.utxos,
    }


def _action_text(entry: exposure.AddressExposure) -> str:
    if entry.move_reason == "exposed_key":
        if entry.script_type == "p2tr" and entry.exposure_kind == "output":
            return (
                "1. In a wallet that supports Native SegWit, create a fresh bc1q… receive address. "
                "A new Taproot address will not hide its output key. "
                "2. Send the full balance shown here to that fresh non-Taproot address. "
                "3. Use a different fresh address for each unrelated move, wait for confirmation, and run this audit again. "
                "4. Do not send new coins to the old Taproot address. Moving does not change its public "
                "history; it protects the coins at a new key. If you prefer Taproot's features, "
                "you can ignore this strict-mode recommendation."
            )
        steps = [
            "Open your Bitcoin wallet and choose Receive to create a brand-new address. Do not reuse an address from this report.",
            "Send the full balance shown here to that fresh address. If your wallet supports coin control, select only this address's coins.",
            "Use a different fresh address for each separate move; do not combine unrelated coins into one address.",
            (
                "Wait for the transaction to confirm, then run this audit again. Never send more coins to the old address. "
                "Moving does not erase the old public history; it protects these coins at a fresh key."
            ),
        ]
        if entry.script_type == "p2tr":
            steps[0] = (
                "Create a fresh Taproot address in your wallet. Note that Taproot output keys are visible by design; "
                "this move addresses the extra script-path key exposure reported here."
            )
        return " ".join(f"{index + 1}. {step}" for index, step in enumerate(steps))
    if entry.move_reason == "reused":
        return (
            "1. Create a fresh receive address in your wallet. "
            "2. Move this balance there to break the reuse pattern; use a separate fresh address for each unrelated coin. "
            "3. Share only that new address going forward, and run the audit again after confirmation. "
            "Moving does not erase the old public history; it protects these coins at a fresh key."
        )
    return ""


def satoshis(value: int) -> str:
    return f"{value / 100_000_000:.8f} BTC"