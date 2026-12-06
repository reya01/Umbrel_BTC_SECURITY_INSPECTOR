"""Watch-only descriptor and extended-public-key handling.

Only public data is accepted.  Private extended keys, WIF keys and seed phrases
are rejected before they reach the descriptor parser.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from embit import bip32, networks, script
from embit.descriptor import Descriptor

from . import descriptor_checksum

MAINNET_XPUB_VERSIONS = {
    networks.NETWORKS["main"][name] for name in ("xpub", "ypub", "zpub", "Ypub", "Zpub")
}
MAINNET_XPUB = networks.NETWORKS["main"]["xpub"]
TESTNET_VERSIONS = {
    networks.NETWORKS["test"][name] for name in ("xpub", "ypub", "zpub", "Ypub", "Zpub")
}
PRIVATE_PREFIXES = (
    "xprv", "yprv", "zprv", "Yprv", "Zprv", "tprv", "uprv", "vprv", "Uprv", "Vprv",
)
EXTENDED_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:xpub|ypub|zpub|Ypub|Zpub|tpub|upub|vpub|Upub|Vpub)[1-9A-HJ-NP-Za-km-z]+"
)
PRIVATE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:xprv|yprv|zprv|Yprv|Zprv|tprv|uprv|vprv|Uprv|Vprv)[1-9A-HJ-NP-Za-km-z]+"
)

ADDRESS_TYPES = {
    "auto": "Auto-detect common types",
    "wpkh": "Native SegWit (BIP84)",
    "sh-wpkh": "Nested SegWit (BIP49)",
    "pkh": "Legacy (BIP44)",
    "tr": "Taproot (BIP86)",
}
PREFIX_TYPES = {
    "xpub": "auto",
    "ypub": "sh-wpkh",
    "zpub": "wpkh",
}


class InputError(ValueError):
    """A safe, user-facing input error."""


@dataclass
class KeyMaterial:
    """A parsed key and its (normalized) descriptor representation."""

    descriptor: str
    source_kind: str
    script_label: str
    account_path: str = ""
    fingerprint: str = ""
    fixed_address: str = ""
    warnings: list[str] = field(default_factory=list)


def _normalize_extended_key(text: str) -> tuple[str, int]:
    """Return a canonical xpub/tpub string and its original version.

    embit parses SLIP-132 versions, but descriptor tooling is most consistent
    when the key itself is normalized to the BIP32 xpub/tpub version.  Changing
    only the version bytes does not change the public key or chain code.
    """
    try:
        key = bip32.HDKey.from_base58(text)
    except Exception as exc:
        raise InputError(
            "That extended public key is not valid. Check that you copied it completely and did not change any characters."
        ) from exc
    if key.is_private:
        raise InputError("Private keys are not accepted. Paste an xpub or a watch-only descriptor.")
    try:
        raw = bip32.base58.decode_check(text)
    except Exception as exc:
        raise InputError("That extended public key has an invalid checksum.") from exc
    version = int.from_bytes(raw[:4], "big")
    target = (
        networks.NETWORKS["main"]["xpub"]
        if version in MAINNET_XPUB_VERSIONS
        else networks.NETWORKS["test"]["xpub"]
    )
    normalized = bip32.HDKey.parse(key.serialize(target)).to_base58()
    return normalized, version


def normalize_extended_keys_in_descriptor(value: str) -> tuple[str, set[int]]:
    versions: set[int] = set()

    def replace(match: re.Match[str]) -> str:
        normalized, version = _normalize_extended_key(match.group(0))
        versions.add(version)
        return normalized

    return EXTENDED_KEY_RE.sub(replace, value), versions


def validate_descriptor_checksum(value: str) -> None:
    """Validate a BIP-380 checksum when the user supplied one."""
    if "#" not in value:
        return
    body, checksum = value.rsplit("#", 1)
    if not re.fullmatch(r"[a-z0-9]{8}", checksum):
        raise InputError("The descriptor checksum must be eight lowercase letters or numbers.")
    if not descriptor_checksum.verify(body, checksum):
        raise InputError(
            "The descriptor checksum does not match. Re-copy the complete descriptor from your wallet."
        )


def _descriptor_body(value: str) -> str:
    return value.split("#", 1)[0].strip()


def _extract_metadata(descriptor: str) -> tuple[str, str]:
    origin = re.search(r"\[([0-9a-fA-F]{8})((?:/[^\]]+)?)\]", descriptor)
    if not origin:
        return "", ""
    return origin.group(1).lower(), "m" + origin.group(2).replace("h", "'")


def _script_label(desc: Descriptor) -> str:
    if desc.taproot:
        return "Taproot"
    if desc.wsh and desc.sh:
        return "Nested SegWit script"
    if desc.wsh:
        return "Native SegWit script"
    if desc.wpkh and desc.sh:
        return "Nested SegWit"
    if desc.wpkh:
        return "Native SegWit"
    if desc.sh:
        return "Legacy script"
    return "Legacy"


def parse_watch_only(value: str, bare_type: str = "auto") -> list[KeyMaterial]:
    """Parse a descriptor or a bare extended public key into scan plans.

    Bare keys are assumed to be account-level keys.  Their receive and change
    branches are scanned as /0/index and /1/index.
    """
    if value is None:
        raise InputError("Paste a watch-only descriptor or xpub.")
    original = value.strip()
    if re.fullmatch(r"[a-zA-Z]+(?:\s+[a-zA-Z]+){11,23}", original):
        raise InputError(
            "That looks like a seed phrase. Never paste it into a website. "
            "Use an xpub or a watch-only descriptor instead."
        )
    value = "".join(value.split())
    if not value:
        raise InputError("Paste a watch-only descriptor or xpub.")
    if len(value) > 20_000:
        raise InputError("That input is too large. A descriptor or xpub is normally under 1 KB.")

    if (
        PRIVATE_KEY_RE.search(value)
        or any(p in value for p in PRIVATE_PREFIXES)
        or re.fullmatch(r"[5KL][1-9A-HJ-NP-Za-km-z]{25,52}", value)
    ):
        raise InputError(
            "Private key material detected. Never paste a seed phrase, xprv or WIF key into a website. "
            "Use an xpub or a watch-only descriptor instead."
        )
    if bare_type not in ADDRESS_TYPES:
        raise InputError("Unknown address type.")

    # A bare extended key, optionally with a key origin.
    bare_match = re.fullmatch(
        r"(?:\[[^\]]+\])?((?:xpub|ypub|zpub|Ypub|Zpub|tpub|upub|vpub|Upub|Vpub)[1-9A-HJ-NP-Za-km-z]+)",
        value,
    )
    if bare_match:
        key_text = bare_match.group(1)
        prefix = next(p for p in PREFIX_TYPES if key_text.startswith(p)) if key_text[:4] in PREFIX_TYPES else None
        if key_text.startswith(("Ypub", "Zpub")):
            raise InputError(
                "Ypub/Zpub usually denote a multisig wallet and do not say how many signatures are required. "
                "Paste the full multisig descriptor (for example wsh(sortedmulti(...))) instead."
            )
        if key_text.startswith(("tpub", "upub", "vpub", "Upub", "Vpub")):
            raise InputError("Testnet keys are not supported by this mainnet Umbrel app.")
        normalized, _version = _normalize_extended_key(key_text)
        selected = bare_type if bare_type != "auto" else PREFIX_TYPES.get(prefix or "xpub", "auto")
        if selected == "auto":
            # xpub does not declare a script type. Scan every common single-sig type.
            types = ["wpkh", "sh-wpkh", "pkh", "tr"]
        else:
            types = [selected]
        plans: list[KeyMaterial] = []
        for address_type in types:
            descriptor = _descriptor_for_type(address_type, normalized)
            plans.append(
                KeyMaterial(
                    descriptor=descriptor,
                    source_kind="xpub",
                    script_label=ADDRESS_TYPES[address_type],
                    account_path="Account-level key; scanned /0/i and /1/i",
                    warnings=[
                        "An xpub does not declare its address type, so common types were scanned."
                        if len(types) > 1
                        else ""
                    ],
                )
            )
        for plan in plans:
            plan.warnings = [w for w in plan.warnings if w]
        return plans

    # Full descriptor.
    body = _descriptor_body(value)
    if not body:
        raise InputError("The descriptor is empty.")
    address_match = re.fullmatch(r"addr\(([^()]+)\)", body)
    bare_address = bool(
        re.fullmatch(r"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[0-9ac-hj-np-z]{11,71})", body)
    )
    if address_match or bare_address:
        address = address_match.group(1) if address_match else body
        try:
            address_script = script.Script.from_address(address)
        except Exception as exc:
            raise InputError("That is not a valid mainnet Bitcoin address.") from exc
        script_type = address_script.script_type()
        label = {
            "p2pkh": "Legacy address",
            "p2sh": "Legacy script address",
            "p2wpkh": "Native SegWit address",
            "p2wsh": "Native SegWit script address",
            "p2tr": "Taproot address",
        }.get(script_type, "Bitcoin address")
        return [
            KeyMaterial(
                descriptor=f"addr({address})",
                source_kind="address",
                script_label=label,
                fixed_address=address,
                warnings=["This descriptor describes one address, not a whole wallet."],
            )
        ]
    normalized, versions = normalize_extended_keys_in_descriptor(value)
    if versions & TESTNET_VERSIONS:
        raise InputError("Testnet descriptors are not supported by this mainnet Umbrel app.")
    validate_descriptor_checksum(value)
    try:
        parsed = Descriptor.from_string(normalized)
    except Exception as exc:
        raise InputError(f"Could not read that descriptor: {_safe_error(exc)}") from exc
    if parsed.key and parsed.key.is_private:
        raise InputError("Private key material detected. Use a watch-only descriptor.")
    if any(k.is_private for k in parsed.keys):
        raise InputError("Private key material detected. Use a watch-only descriptor.")
    if not parsed.keys:
        raise InputError("This descriptor has no keys to scan.")

    fingerprint, account_path = _extract_metadata(body)
    warnings: list[str] = []
    if not any(k.is_wildcard for k in parsed.keys):
        warnings.append("This descriptor has no wildcard, so it describes one fixed address.")
    if len(parsed.keys) > 1:
        warnings.append("Multisig/miniscript descriptor detected. Public keys are checked for every signer.")
    return [
        KeyMaterial(
            descriptor=normalized,
            source_kind="descriptor",
            script_label=_script_label(parsed),
            account_path=account_path,
            fingerprint=fingerprint,
            warnings=warnings,
        )
    ]


def _descriptor_for_type(address_type: str, xpub: str) -> str:
    if address_type == "wpkh":
        return f"wpkh({xpub}/<0;1>/*)"
    if address_type == "sh-wpkh":
        return f"sh(wpkh({xpub}/<0;1>/*))"
    if address_type == "pkh":
        return f"pkh({xpub}/<0;1>/*)"
    if address_type == "tr":
        return f"tr({xpub}/<0;1>/*)"
    raise InputError("Unsupported address type.")


def _safe_error(exc: Exception) -> str:
    message = str(exc).strip().splitlines()[0]
    # Do not reflect key material in error messages.
    message = re.sub(r"(?:xpub|xprv|zpub|ypub)[1-9A-HJ-NP-Za-km-z]+", "[extended key]", message)
    return message[:240] or exc.__class__.__name__


def descriptor_from_plan(plan: KeyMaterial) -> Descriptor:
    return Descriptor.from_string(plan.descriptor)


def branch_labels(desc: Descriptor) -> list[tuple[int, str, str]]:
    """Return (branch argument, display path, role) for this descriptor."""
    branch_values: list[int] | None = None
    branch_count = 1
    incompatible = False
    for key in desc.keys:
        if key.num_branches > 1:
            values = list(key.branches or [])
            if branch_values is None:
                branch_values = values
                branch_count = len(values)
            elif len(values) != branch_count:
                incompatible = True
            elif values != branch_values:
                # Multisig cosigners can use different multipath values while
                # still sharing the same branch indexes (for example <0;1> and
                # <1;2>).  Derive by branch argument, not by the first value.
                branch_values = []
    if incompatible:
        return [(0, "", "addresses")]
    if branch_values is not None:
        result = []
        for branch_arg in range(branch_count):
            value = branch_values[branch_arg] if branch_values else branch_arg
            role = "receive" if value == 0 else "change" if value == 1 else "addresses"
            result.append((branch_arg, str(value), role))
        return result

    # Fixed-path descriptors such as .../0/* are common. Use the final fixed
    # path element before the wildcard to label the branch.
    match = re.search(r"/([0-9]+)(?:h|')?/\*", _descriptor_body(desc.to_string()))
    value = match.group(1) if match else ""
    role = "receive" if value == "0" else "change" if value == "1" else "addresses"
    return [(0, value, role)]


def iter_derived(
    plan: KeyMaterial,
) -> Iterable[tuple[Descriptor, int, int, str, str, str]]:
    """Yield (derived descriptor, branch arg, index, path, role, display branch)."""
    desc = descriptor_from_plan(plan)
    branches = branch_labels(desc)
    wildcard = any(k.is_wildcard for k in desc.keys)
    if not wildcard:
        for branch_arg, branch_path, role in branches:
            yield desc.derive(0, branch_index=branch_arg), branch_arg, 0, branch_path, role, branch_path
        return
    for branch_arg, branch_path, role in branches:
        # The scanner drives the index loop so it can stop at the gap limit.
        yield desc, branch_arg, -1, branch_path, role, branch_path


def pubkeys_for_derived(desc: Descriptor) -> list[str]:
    """Return SEC public keys for keys in a derived descriptor."""
    result: list[str] = []
    for key in desc.keys:
        try:
            sec = key.get_public_key().sec().hex()
            if sec not in result:
                result.append(sec)
        except Exception:  # noqa: BLE001, S112 - try every key in a descriptor
            continue
    return result