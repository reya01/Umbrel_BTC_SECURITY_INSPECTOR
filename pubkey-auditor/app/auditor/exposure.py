"""On-chain public-key exposure helpers.

The important distinction is between an *address* (normally a hash) and the
*public key* behind it.  For P2PKH, P2WPKH and P2SH-P2WPKH the public key is
not in the output script.  Spending the output reveals it.  Sending more coins
to that address afterwards means they are sent to an already-public key.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from embit import ec

PUSH_RE = re.compile(r"OP_PUSH(?:BYTES|DATA[12])_(\d+)\s+([0-9a-fA-F]+)")


@dataclass
class SpendEvidence:
    txid: str
    confirmed: bool
    block_height: int | None = None
    block_time: int | None = None
    pubkeys: list[str] = field(default_factory=list)
    xonly_pubkeys: list[str] = field(default_factory=list)
    reveal_kind: str = "spend"


@dataclass
class AddressExposure:
    """A funded/used address and everything learned from its history."""

    address: str
    path: str
    role: str
    script_type: str
    script_label: str
    branch_index: int
    address_index: int
    balance: int = 0
    confirmed_balance: int = 0
    mempool_balance: int = 0
    funded_count: int = 0
    spent_count: int = 0
    tx_count: int = 0
    mempool_funded_count: int = 0
    mempool_spent_count: int = 0
    reused: bool = False
    key_exposed: bool = False
    exposure_kind: str = "none"  # none, spend, script, output, sibling
    exposure_txids: list[str] = field(default_factory=list)
    exposed_pubkeys: list[str] = field(default_factory=list)
    derived_pubkeys: list[str] = field(default_factory=list)
    taproot_output_key: str = ""
    utxos: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, str]] = field(default_factory=list)
    needs_move: bool = False
    move_reason: str = "none"  # none, exposed_key, reused
    action_priority: int = 0
    history_complete: bool = True

    @property
    def used(self) -> bool:
        return (self.tx_count + self.mempool_funded_count + self.mempool_spent_count) > 0

    def add_finding(self, code: str, severity: str, title: str, detail: str) -> None:
        item = {"code": code, "severity": severity, "title": title, "detail": detail}
        if item not in self.findings:
            self.findings.append(item)


def is_valid_pubkey(data: bytes) -> bool:
    if not (len(data) == 33 and data[0] in (2, 3)) and not (len(data) == 65 and data[0] == 4):
        return False
    try:
        ec.PublicKey.parse(data)
        return True
    except Exception:  # noqa: BLE001 - embit raises several exception types
        return False


def is_valid_xonly(data: bytes) -> bool:
    if len(data) != 32:
        return False
    try:
        ec.PublicKey.from_xonly(data)
        return True
    except Exception:  # noqa: BLE001 - embit raises several exception types
        return False


def pushed_bytes(asm: str | None) -> Iterable[bytes]:
    if not asm:
        return
    for match in PUSH_RE.finditer(asm):
        value = match.group(2)
        if len(value) % 2 == 0:
            try:
                yield bytes.fromhex(value)
            except ValueError:
                continue


def pubkeys_in_asm(asm: str | None) -> list[str]:
    result: list[str] = []
    for value in pushed_bytes(asm):
        if is_valid_pubkey(value):
            encoded = value.hex()
            if encoded not in result:
                result.append(encoded)
    return result


def xonly_in_asm(asm: str | None) -> list[str]:
    result: list[str] = []
    for value in pushed_bytes(asm):
        if is_valid_xonly(value):
            encoded = value.hex()
            if encoded not in result:
                result.append(encoded)
    return result


def _witness_pubkeys(vin: dict[str, Any], include_all: bool = True) -> list[str]:
    result: list[str] = []
    witness = vin.get("witness") or []
    if not isinstance(witness, list):
        return result
    candidates = witness if include_all else witness[-1:]
    for item in candidates:
        if not isinstance(item, str) or len(item) % 2:
            continue
        try:
            value = bytes.fromhex(item)
        except ValueError:
            continue
        if is_valid_pubkey(value) and value.hex() not in result:
            result.append(value.hex())
    return result


def _prevout_type(vin: dict[str, Any]) -> str:
    return ((vin.get("prevout") or {}).get("scriptpubkey_type") or "").lower()


def extract_spend_evidence(vin: dict[str, Any], tx: dict[str, Any]) -> SpendEvidence | None:
    """Extract public keys revealed by one input, if any.

    Exact pubkeys are returned when they can be parsed.  A caller may still
    conservatively mark a P2PKH/P2WPKH key as revealed when a spend exists but
    the explorer returned incomplete witness data.
    """
    prevout_type = _prevout_type(vin)
    status = tx.get("status") or {}
    evidence = SpendEvidence(
        txid=tx.get("txid", ""),
        confirmed=bool(status.get("confirmed")),
        block_height=status.get("block_height"),
        block_time=status.get("block_time"),
    )

    if prevout_type == "p2pk":
        evidence.pubkeys = pubkeys_in_asm((vin.get("prevout") or {}).get("scriptpubkey_asm"))
        evidence.reveal_kind = "p2pk"
        return evidence
    if prevout_type == "multisig":
        evidence.pubkeys = pubkeys_in_asm((vin.get("prevout") or {}).get("scriptpubkey_asm"))
        evidence.reveal_kind = "bare-multisig"
        return evidence
    if prevout_type == "p2pkh":
        evidence.pubkeys = pubkeys_in_asm(vin.get("scriptsig_asm"))
        evidence.reveal_kind = "p2pkh-spend"
        return evidence
    if prevout_type == "p2wpkh":
        evidence.pubkeys = _witness_pubkeys(vin, include_all=False)
        evidence.reveal_kind = "p2wpkh-spend"
        return evidence
    if prevout_type in {"p2sh", "p2wsh"}:
        evidence.pubkeys = pubkeys_in_asm(vin.get("inner_witnessscript_asm"))
        for pubkey in pubkeys_in_asm(vin.get("inner_redeemscript_asm")):
            if pubkey not in evidence.pubkeys:
                evidence.pubkeys.append(pubkey)
        for pubkey in _witness_pubkeys(vin, include_all=True):
            if pubkey not in evidence.pubkeys:
                evidence.pubkeys.append(pubkey)
        inner_redeem = vin.get("inner_redeemscript_asm") or ""
        if "OP_0 OP_PUSHBYTES_20" in inner_redeem:
            evidence.reveal_kind = "p2sh-p2wpkh-spend"
        else:
            evidence.reveal_kind = "script-spend"
        return evidence
    if prevout_type == "p2tr":
        # The Taproot output key is in the output script from the moment the
        # address is funded.  Script-path spends can additionally reveal keys
        # used by the spent script, but a normal key-path spend does not.
        witness = vin.get("witness") or []
        if len(witness) >= 2:
            # With an annex the script is third from last; otherwise second.
            script_index = -2
            if witness[-1].startswith("50"):
                script_index = -3
            if len(witness) >= abs(script_index):
                try:
                    script_bytes = bytes.fromhex(witness[script_index])
                except ValueError:
                    script_bytes = b""
                if script_bytes:
                    # Parse x-only pushes from the raw script via a tiny ASM
                    # conversion below.  Only exact descriptor keys matter, so
                    # false positives are harmless.
                    for value in _raw_push_data(script_bytes):
                        if is_valid_xonly(value):
                            encoded = value.hex()
                            if encoded not in evidence.xonly_pubkeys:
                                evidence.xonly_pubkeys.append(encoded)
        evidence.reveal_kind = "taproot-script-path" if evidence.xonly_pubkeys else "taproot-key-path"
        return evidence
    return None


def _raw_push_data(script: bytes) -> Iterable[bytes]:
    """Yield direct pushes from a raw script (best-effort, bounds checked)."""
    index = 0
    while index < len(script):
        opcode = script[index]
        index += 1
        size = None
        if 1 <= opcode <= 75:
            size = opcode
        elif opcode == 76 and index < len(script):  # OP_PUSHDATA1
            size = script[index]
            index += 1
        elif opcode == 77 and index + 1 < len(script):  # OP_PUSHDATA2
            size = int.from_bytes(script[index : index + 2], "little")
            index += 2
        if size is None:
            continue
        if index + size > len(script):
            return
        yield script[index : index + size]
        index += size


def find_address_spends(
    address: str, transactions: Iterable[dict[str, Any]]
) -> list[tuple[dict[str, Any], SpendEvidence]]:
    """Find inputs in a transaction list that spend this address."""
    found: list[tuple[dict[str, Any], SpendEvidence]] = []
    for tx in transactions:
        for vin in tx.get("vin") or []:
            prevout = vin.get("prevout") or {}
            if prevout.get("scriptpubkey_address") != address:
                continue
            evidence = extract_spend_evidence(vin, tx)
            if evidence is not None:
                found.append((tx, evidence))
    return found


def classify_spend(
    script_type: str,
    derived_pubkeys: list[str],
    spends: list[tuple[dict[str, Any], SpendEvidence]],
) -> tuple[bool, list[str], list[str], str]:
    """Return (key_exposed, txids, exposed_pubkeys, exposure_kind)."""
    if not spends:
        return False, [], [], "none"
    txids: list[str] = []
    pubkeys: list[str] = []
    kinds: set[str] = set()
    for tx, evidence in spends:
        if evidence.txid and evidence.txid not in txids:
            txids.append(evidence.txid)
        kinds.add(evidence.reveal_kind)
        for pubkey in evidence.pubkeys:
            if pubkey not in pubkeys:
                pubkeys.append(pubkey)

    if script_type in {"p2pkh", "p2wpkh", "p2sh-p2wpkh"}:
        # These script types always reveal the spending public key.  If the
        # explorer omitted it, we still know it is exposed.
        for pubkey in derived_pubkeys:
            if pubkey not in pubkeys:
                pubkeys.append(pubkey)
        return True, txids, pubkeys, "spend"
    if script_type in {"p2wsh", "p2sh-p2wsh", "p2sh", "multisig", "p2pk"}:
        # Spending reveals the redeem/witness script.  For the standard
        # multisig and miniscript descriptors this app accepts, the public keys
        # are part of that script (or are supplied in the witness for pk_h).
        for pubkey in derived_pubkeys:
            if pubkey not in pubkeys:
                pubkeys.append(pubkey)
        return True, txids, pubkeys, "script"
    if script_type == "p2tr":
        # Output-key visibility is handled separately, not presented as a new
        # spend leak.  Only report extra script-path key exposure when the
        # revealed key actually belongs to this descriptor.  A random 32-byte
        # script push can be a valid x-only curve point without being a key.
        derived_xonly = {
            xonly
            for pubkey in derived_pubkeys
            if (xonly := _xonly_from_sec(pubkey))
        }
        matched_xonly: list[str] = []
        for _, evidence in spends:
            for pubkey in evidence.xonly_pubkeys:
                if pubkey in derived_xonly and pubkey not in matched_xonly:
                    matched_xonly.append(pubkey)
        if matched_xonly:
            return True, txids, matched_xonly, "script"
        return False, txids, [], "none"
    return bool(pubkeys), txids, pubkeys, "spend" if pubkeys else "none"


def _xonly_from_sec(pubkey: str) -> str:
    """Return the x-only form of a hex SEC public key, if it has one."""
    if len(pubkey) == 66:
        return pubkey[2:]
    if len(pubkey) == 130:
        return pubkey[2:66]
    return ""


def find_sibling_exposures(
    exposures: list[AddressExposure],
) -> list[tuple[str, str, str]]:
    """Mark addresses whose key was revealed by a different address.

    Returns tuples of (address, exposed pubkey, revealing address).  This catches
    unusual but real cases where one key is used under multiple script types or
    appears in multiple multisig descriptors.
    """
    revealing: dict[str, tuple[str, str]] = {}
    for exposure in exposures:
        if exposure.key_exposed and exposure.script_type != "p2tr":
            txid = exposure.exposure_txids[0] if exposure.exposure_txids else ""
            for pubkey in exposure.exposed_pubkeys:
                revealing.setdefault(pubkey, (exposure.address, txid))
    links: list[tuple[str, str, str]] = []
    if not revealing:
        return links
    for exposure in exposures:
        if exposure.script_type == "p2tr":
            continue
        for pubkey in exposure.derived_pubkeys:
            if pubkey in revealing and revealing[pubkey][0] != exposure.address:
                revealing_address, revealing_txid = revealing[pubkey]
                links.append((exposure.address, pubkey, revealing_address))
                if not exposure.key_exposed:
                    exposure.key_exposed = True
                    exposure.exposure_kind = "sibling"
                if pubkey not in exposure.exposed_pubkeys:
                    exposure.exposed_pubkeys.append(pubkey)
                if revealing_txid and revealing_txid not in exposure.exposure_txids:
                    exposure.exposure_txids.append(revealing_txid)
    return links