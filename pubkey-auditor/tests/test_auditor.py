from __future__ import annotations

import json
from typing import ClassVar

import pytest
from auditor import descriptor_checksum
from auditor.descriptors import (
    InputError,
    descriptor_from_plan,
    parse_watch_only,
)
from auditor.exposure import (
    AddressExposure,
    extract_spend_evidence,
    find_address_spends,
    find_sibling_exposures,
)
from auditor.scanner import ScanJob, ScanOptions, run_scan
from embit import bip32, bip39


@pytest.fixture(scope="module")
def root_key():
    mnemonic = bip39.mnemonic_from_bytes(bytes(range(32)))
    return bip32.HDKey.from_seed(bip39.mnemonic_to_seed(mnemonic))


@pytest.fixture(scope="module")
def account_xpub(root_key):
    return root_key.derive("m/84h/0h/0h").to_public().to_base58()


def address_for(xpub: str, kind: str, index: int) -> str:
    plan = parse_watch_only(xpub, kind)[0]
    desc = descriptor_from_plan(plan)
    return desc.derive(index, branch_index=0).address()


def pubkey_for(xpub: str, kind: str, index: int) -> str:
    from auditor.descriptors import pubkeys_for_derived

    plan = parse_watch_only(xpub, kind)[0]
    desc = descriptor_from_plan(plan)
    return pubkeys_for_derived(desc.derive(index, branch_index=0))[0]


def test_descriptor_checksum_bip380_vector():
    assert descriptor_checksum.create("raw(deadbeef)") == "89f8spxm"
    assert descriptor_checksum.verify("raw(deadbeef)", "89f8spxm")
    assert not descriptor_checksum.verify("raw(deadbeef)", "89f8spxn")


def test_private_material_is_rejected(root_key):
    private = root_key.derive("m/84h/0h/0h").to_base58()
    with pytest.raises(InputError, match="Private key"):
        parse_watch_only(private)
    with pytest.raises(InputError, match="seed phrase"):
        parse_watch_only("abandon " * 11 + "about")


def test_bare_xpub_scans_common_types(account_xpub):
    plans = parse_watch_only(account_xpub)
    assert [plan.script_label for plan in plans] == [
        "Native SegWit (BIP84)",
        "Nested SegWit (BIP49)",
        "Legacy (BIP44)",
        "Taproot (BIP86)",
    ]
    assert address_for(account_xpub, "wpkh", 0) == "bc1qslk39wvggqa0vl8nd6jckaz54dw3vk45c5w60m"


def test_slip132_prefix_selects_address_type(root_key):
    from embit import networks

    public = root_key.derive("m/84h/0h/0h").to_public()
    zpub = bip32.HDKey.parse(public.serialize(networks.NETWORKS["main"]["zpub"])).to_base58()
    assert len(parse_watch_only(zpub)) == 1
    assert parse_watch_only(zpub)[0].script_label == "Native SegWit (BIP84)"


def test_fixed_pubkey_descriptor(account_xpub):
    pubkey = pubkey_for(account_xpub, "pkh", 0)
    plan = parse_watch_only(f"pkh({pubkey})")[0]
    assert descriptor_from_plan(plan).address() == address_for(account_xpub, "pkh", 0)


def test_addr_descriptor(account_xpub):
    address = address_for(account_xpub, "wpkh", 0)
    plan = parse_watch_only(f"addr({address})")[0]
    assert plan.fixed_address == address
    assert plan.source_kind == "address"
    assert plan.script_label == "Native SegWit address"
    assert parse_watch_only(address)[0].fixed_address == address


def test_invalid_addr_descriptor_is_rejected():
    with pytest.raises(InputError, match="valid mainnet"):
        parse_watch_only("addr(not-an-address)")


def test_extracts_p2pkh_public_key():
    pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    tx = {
        "txid": "ab" * 32,
        "status": {"confirmed": True, "block_height": 100, "block_time": 1234},
        "vin": [
            {
                "prevout": {"scriptpubkey_type": "p2pkh", "scriptpubkey_address": "addr"},
                "scriptsig_asm": f"OP_PUSHBYTES_71 {'00' * 71} OP_PUSHBYTES_33 {pubkey}",
            }
        ],
    }
    evidence = extract_spend_evidence(tx["vin"][0], tx)
    assert evidence is not None
    assert evidence.pubkeys == [pubkey]
    assert find_address_spends("addr", [tx])[0][1].pubkeys == [pubkey]


def test_extracts_p2wpkh_public_key():
    pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    vin = {
        "prevout": {"scriptpubkey_type": "p2wpkh", "scriptpubkey_address": "addr"},
        "witness": ["30" * 71, pubkey],
    }
    evidence = extract_spend_evidence(vin, {"txid": "cd" * 32, "status": {}})
    assert evidence is not None
    assert evidence.pubkeys == [pubkey]


def test_sibling_key_exposure_is_linked():
    first = AddressExposure(
        address="one",
        path="0/0",
        role="receive",
        script_type="p2pkh",
        script_label="Legacy",
        branch_index=0,
        address_index=0,
        key_exposed=True,
        exposed_pubkeys=["02" + "11" * 32],
        derived_pubkeys=["02" + "11" * 32],
        exposure_txids=["ab" * 32],
    )
    second = AddressExposure(
        address="two",
        path="0/0",
        role="receive",
        script_type="p2wpkh",
        script_label="Native SegWit",
        branch_index=0,
        address_index=0,
        derived_pubkeys=["02" + "11" * 32],
    )
    links = find_sibling_exposures([first, second])
    assert links == [("two", "02" + "11" * 32, "one")]
    assert second.key_exposed
    assert second.exposure_kind == "sibling"
    assert second.exposure_txids == ["ab" * 32]
    assert "one" not in second.exposure_txids  # addresses must not leak into tx links


class FakeMempool:
    stats: ClassVar[dict] = {}
    transactions: ClassVar[dict] = {}
    utxos: ClassVar[dict] = {}
    tip = 123456

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def tip_height(self):
        return self.tip

    def address(self, address):
        return self.stats.get(
            address,
            {
                "chain_stats": {
                    "funded_txo_count": 0,
                    "funded_txo_sum": 0,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0,
                    "tx_count": 0,
                },
                "mempool_stats": {
                    "funded_txo_count": 0,
                    "funded_txo_sum": 0,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0,
                    "tx_count": 0,
                },
            },
        )

    def address_transactions(self, address):
        return self.transactions.get(address, [])

    def address_transactions_chain(self, address, last_seen_txid):
        return []

    def address_utxos(self, address):
        return self.utxos.get(address, [])


def stats(funded_count=0, funded_sum=0, spent_count=0, spent_sum=0, tx_count=0):
    return {
        "chain_stats": {
            "funded_txo_count": funded_count,
            "funded_txo_sum": funded_sum,
            "spent_txo_count": spent_count,
            "spent_txo_sum": spent_sum,
            "tx_count": tx_count,
        },
        "mempool_stats": {
            "funded_txo_count": 0,
            "funded_txo_sum": 0,
            "spent_txo_count": 0,
            "spent_txo_sum": 0,
            "tx_count": 0,
        },
    }


def test_scan_finds_reused_exposed_funded_address(monkeypatch, account_xpub):
    address = address_for(account_xpub, "wpkh", 0)
    pubkey = pubkey_for(account_xpub, "wpkh", 0)
    spend_tx = {
        "txid": "ef" * 32,
        "status": {"confirmed": True, "block_height": 100, "block_time": 1234},
        "vin": [
            {
                "prevout": {"scriptpubkey_type": "p2wpkh", "scriptpubkey_address": address},
                "witness": ["30" * 71, pubkey],
            }
        ],
    }
    FakeMempool.stats = {
        address: stats(funded_count=2, funded_sum=150_000, spent_count=1, spent_sum=50_000, tx_count=3)
    }
    FakeMempool.transactions = {address: [spend_tx]}
    FakeMempool.utxos = {
        address: [{"txid": "12" * 32, "vout": 0, "value": 100_000, "status": {"confirmed": True}}]
    }
    monkeypatch.setattr("auditor.scanner.MempoolClient", FakeMempool)

    plans = parse_watch_only(account_xpub, "wpkh")
    result = run_scan(ScanJob(id="test"), plans, ScanOptions(gap_limit=1, max_index=20))

    assert result["scanned_addresses"] == 3  # receive index 0 + gap, change index 0 + gap
    assert result["used_addresses"] == 1
    assert result["reused_count"] == 1
    assert result["exposed_count"] == 1
    assert result["action_count"] == 1
    assert result["exposed_balance"] == 100_000
    finding = result["actionable"][0]
    assert finding["address"] == address
    assert finding["move_reason"] == "exposed_key"
    assert finding["exposed_pubkeys"] == [pubkey]
    assert finding["utxos"][0]["value"] == 100_000
    assert account_xpub not in json.dumps(result)


def test_scan_single_address_descriptor(monkeypatch, account_xpub):
    address = address_for(account_xpub, "wpkh", 0)
    pubkey = pubkey_for(account_xpub, "wpkh", 0)
    spend_tx = {
        "txid": "ef" * 32,
        "status": {"confirmed": True},
        "vin": [
            {
                "prevout": {"scriptpubkey_type": "p2wpkh", "scriptpubkey_address": address},
                "witness": ["30" * 71, pubkey],
            }
        ],
    }
    FakeMempool.stats = {
        address: stats(funded_count=2, funded_sum=150_000, spent_count=1, spent_sum=50_000, tx_count=3)
    }
    FakeMempool.transactions = {address: [spend_tx]}
    FakeMempool.utxos = {
        address: [{"txid": "12" * 32, "vout": 0, "value": 100_000, "status": {"confirmed": True}}]
    }
    monkeypatch.setattr("auditor.scanner.MempoolClient", FakeMempool)

    result = run_scan(
        ScanJob(id="test"),
        parse_watch_only(f"addr({address})"),
        ScanOptions(gap_limit=1, max_index=20),
    )
    assert result["script_sets"] == [{"type": "Native SegWit address", "mode": "address"}]
    assert result["action_count"] == 1
    assert result["actionable"][0]["address"] == address
    assert result["actionable"][0]["path"] == "fixed"
    assert result["actionable"][0]["exposed_pubkeys"] == [pubkey]


def test_scan_separates_historical_exposure(monkeypatch, account_xpub):
    address = address_for(account_xpub, "wpkh", 0)
    pubkey = pubkey_for(account_xpub, "wpkh", 0)
    spend_tx = {
        "txid": "ef" * 32,
        "status": {"confirmed": True},
        "vin": [
            {
                "prevout": {"scriptpubkey_type": "p2wpkh", "scriptpubkey_address": address},
                "witness": ["30" * 71, pubkey],
            }
        ],
    }
    FakeMempool.stats = {
        address: stats(funded_count=1, funded_sum=50_000, spent_count=1, spent_sum=50_000, tx_count=2)
    }
    FakeMempool.transactions = {address: [spend_tx]}
    FakeMempool.utxos = {}
    monkeypatch.setattr("auditor.scanner.MempoolClient", FakeMempool)

    result = run_scan(
        ScanJob(id="test"),
        parse_watch_only(account_xpub, "wpkh"),
        ScanOptions(gap_limit=1, max_index=20),
    )
    assert result["action_count"] == 0
    assert result["historical_count"] == 1
    assert result["historical"][0]["key_exposed"]
    assert not result["historical"][0]["needs_move"]


def test_scan_reused_unspent_address_is_privacy_action(monkeypatch, account_xpub):
    address = address_for(account_xpub, "wpkh", 0)
    FakeMempool.stats = {address: stats(funded_count=2, funded_sum=100_000, tx_count=2)}
    FakeMempool.transactions = {}
    FakeMempool.utxos = {
        address: [{"txid": "12" * 32, "vout": 1, "value": 100_000, "status": {"confirmed": True}}]
    }
    monkeypatch.setattr("auditor.scanner.MempoolClient", FakeMempool)

    result = run_scan(
        ScanJob(id="test"),
        parse_watch_only(account_xpub, "wpkh"),
        ScanOptions(gap_limit=1, max_index=20),
    )
    assert result["exposed_count"] == 0
    assert result["action_count"] == 1
    assert result["actionable"][0]["move_reason"] == "reused"
    assert not result["actionable"][0]["key_exposed"]


def test_clean_used_address_is_not_a_historical_finding(monkeypatch, account_xpub):
    address = address_for(account_xpub, "wpkh", 0)
    FakeMempool.stats = {address: stats(funded_count=1, funded_sum=25_000, tx_count=1)}
    FakeMempool.transactions = {}
    FakeMempool.utxos = {
        address: [{"txid": "12" * 32, "vout": 1, "value": 25_000, "status": {"confirmed": True}}]
    }
    monkeypatch.setattr("auditor.scanner.MempoolClient", FakeMempool)

    result = run_scan(
        ScanJob(id="test"),
        parse_watch_only(account_xpub, "wpkh"),
        ScanOptions(gap_limit=1, max_index=20),
    )
    assert result["used_addresses"] == 1
    assert result["action_count"] == 0
    assert result["historical_count"] == 0
    assert result["historical"] == []


def test_scan_taproot_output_key_is_informational(monkeypatch, account_xpub):
    address = address_for(account_xpub, "tr", 0)
    FakeMempool.stats = {address: stats(funded_count=1, funded_sum=25_000, tx_count=1)}
    FakeMempool.transactions = {}
    FakeMempool.utxos = {
        address: [{"txid": "12" * 32, "vout": 1, "value": 25_000, "status": {"confirmed": True}}]
    }
    monkeypatch.setattr("auditor.scanner.MempoolClient", FakeMempool)

    result = run_scan(
        ScanJob(id="test"),
        parse_watch_only(account_xpub, "tr"),
        ScanOptions(gap_limit=1, max_index=20),
    )
    assert result["exposed_count"] == 0
    assert result["taproot_output_key_count"] == 1
    assert result["action_count"] == 0
    assert result["historical_count"] == 1
    finding = result["historical"][0]
    assert finding["taproot_output_key"]
    assert any(item["code"] == "taproot-output-key" for item in finding["findings"])


def test_strict_mode_marks_taproot_output_key_for_move(monkeypatch, account_xpub):
    address = address_for(account_xpub, "tr", 0)
    FakeMempool.stats = {address: stats(funded_count=1, funded_sum=25_000, tx_count=1)}
    FakeMempool.transactions = {}
    FakeMempool.utxos = {
        address: [{"txid": "12" * 32, "vout": 1, "value": 25_000, "status": {"confirmed": True}}]
    }
    monkeypatch.setattr("auditor.scanner.MempoolClient", FakeMempool)

    result = run_scan(
        ScanJob(id="test"),
        parse_watch_only(account_xpub, "tr"),
        ScanOptions(gap_limit=1, max_index=20, strict_key_hiding=True),
    )
    assert result["exposed_count"] == 1
    assert result["action_count"] == 1
    assert result["actionable"][0]["exposure_kind"] == "output"
    assert "non-Taproot" in result["actionable"][0]["action"]