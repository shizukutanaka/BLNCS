"""Regression tests for resilient loading of JSON state files."""

import hashlib
import json
import logging
from dataclasses import asdict

import pytest

import blncs.lightning.invoice_manager as invoice_mod
import blncs.lightning.payment_manager as payment_mod
from blncs.core.disaster_recovery import DisasterRecoverySystem
from blncs.lightning.channel_manager import ChannelManager
from blncs.lightning.htlc_manager import HTLCManager
from blncs.lightning.invoice_manager import InvoiceManager
from blncs.lightning.payment_manager import PaymentManager, PaymentRecord
from blncs.lightning.routing_manager import RoutingManager
from blncs.lightning.watchtower import LightningWatchtower
from blncs.utils.lightweight_backup import LightweightBackupManager


def test_payment_loader_skips_bad_entry_and_save_preserves_valid_entries(tmp_path):
    data_dir = tmp_path / "payments"
    data_dir.mkdir()
    valid_payment = {
        "payment_hash": "validhash",
        "payment_request": "lnvalid",
        "amount": 10,
        "status": "succeeded",
        "type": "payment",
        "memo": "",
        "fees": 0,
        "created_at": 1.0,
        "settled_at": 2.0,
    }
    (data_dir / "payments.json").write_text(
        json.dumps({"badhash": None, "validhash": valid_payment}),
        encoding="utf-8",
    )

    manager = PaymentManager(str(data_dir))

    assert set(manager.payments) == {"validhash"}
    assert manager.dropped_entry_count == 1
    assert manager.load_payments() == 1

    manager.add_payment(
        PaymentRecord(
            payment_hash="newhash",
            payment_request="lnnew",
            amount=1,
            status="pending",
            type="payment",
        )
    )

    stored = json.loads((data_dir / "payments.json").read_text(encoding="utf-8"))
    assert set(stored) == {"validhash", "newhash"}
    assert stored["validhash"]["amount"] == 10


def test_invoice_loader_skips_bad_entry_and_save_preserves_valid_entries(tmp_path):
    data_dir = tmp_path / "invoices"
    valid_invoice = {
        "payment_hash": "validinv",
        "payment_request": "lninv",
        "amount_sats": 10,
        "description": "",
        "expiry_seconds": 3600,
        "created_at": 1.0,
        "expires_at": 9999999999.0,
        "status": "pending",
        "settled_at": None,
        "preimage": None,
    }
    data_dir.mkdir()
    (data_dir / "invoices.json").write_text(
        json.dumps({"badinv": None, "validinv": valid_invoice}),
        encoding="utf-8",
    )

    manager = InvoiceManager(str(data_dir))

    assert set(manager.invoices) == {"validinv"}
    assert manager.dropped_entry_count == 1
    assert manager._load_invoices() == 1

    created = manager.create_invoice(25, "new invoice")

    stored = json.loads((data_dir / "invoices.json").read_text(encoding="utf-8"))
    assert set(stored) == {"validinv", created.payment_hash}
    assert stored["validinv"]["amount_sats"] == 10


def _invoice_entry(payment_hash, amount_sats=10):
    return {
        "payment_hash": payment_hash,
        "payment_request": f"ln{payment_hash}",
        "amount_sats": amount_sats,
        "description": "",
        "expiry_seconds": 3600,
        "created_at": 1.0,
        "expires_at": 9999999999.0,
        "status": "pending",
        "settled_at": None,
        "preimage": None,
    }


def test_invoice_loader_drops_invalid_amount_values(tmp_path):
    data_dir = tmp_path / "invoices"
    data_dir.mkdir()
    entries = {
        "validinv": _invoice_entry("validinv", amount_sats=10),
        "amount-none": _invoice_entry("amount-none", amount_sats=None),
        "amount-string": _invoice_entry("amount-string", amount_sats="10"),
        "amount-nan": _invoice_entry("amount-nan", amount_sats=float("nan")),
        "amount-inf": _invoice_entry("amount-inf", amount_sats=float("inf")),
        "amount-neg-inf": _invoice_entry("amount-neg-inf", amount_sats=float("-inf")),
        "amount-bool": _invoice_entry("amount-bool", amount_sats=True),
        "amount-float": _invoice_entry("amount-float", amount_sats=2.5),
        "amount-negative": _invoice_entry("amount-negative", amount_sats=-1),
    }
    (data_dir / "invoices.json").write_text(json.dumps(entries), encoding="utf-8")

    manager = InvoiceManager(str(data_dir))

    assert set(manager.invoices) == {"validinv"}
    assert manager.dropped_entry_count == 8
    assert manager.get_invoice_stats()["total_amount_sats"] == 10


@pytest.mark.parametrize(
    "value",
    [None, "10", True, 2.5, float("nan"), float("inf"), float("-inf"), -1],
)
def test_invoice_manager_rejects_invalid_amount_values_on_create(tmp_path, value):
    manager = InvoiceManager(str(tmp_path))

    with pytest.raises(ValueError, match="amount_sats"):
        manager.create_invoice(value, "invalid amount")

    assert manager.invoices == {}
    assert not (tmp_path / "invoices.json").exists()


def test_invoice_manager_accepts_zero_and_large_integer_amounts(tmp_path):
    large_amount = 10**1000
    manager = InvoiceManager(str(tmp_path))

    zero_invoice = manager.create_invoice(0, "zero amount")
    large_invoice = manager.create_invoice(large_amount, "large amount")

    assert zero_invoice.amount_sats == 0
    assert large_invoice.amount_sats == large_amount
    assert manager.get_invoice_stats()["total_amount_sats"] == large_amount


def test_invoice_write_failure_preserves_existing_state_file(
    tmp_path, monkeypatch, caplog
):
    data_dir = tmp_path / "invoices"
    manager = InvoiceManager(str(data_dir))
    created = manager.create_invoice(10, "valid")
    state_file = data_dir / "invoices.json"
    original = state_file.read_bytes()
    expected = json.dumps({created.payment_hash: created.to_dict()}, indent=2).encode()
    assert original == expected

    def failing_dump(*args, **kwargs):
        raise OSError("simulated write failure")

    with monkeypatch.context() as patch:
        patch.setattr(invoice_mod.json, "dump", failing_dump)
        with caplog.at_level(logging.ERROR):
            manager._save_invoices()

    assert state_file.read_bytes() == original
    assert "simulated write failure" in caplog.text
    assert [path.name for path in data_dir.iterdir()] == ["invoices.json"]

    manager._save_invoices()

    assert state_file.read_bytes() == original


def test_payment_write_failure_preserves_existing_state_file(
    tmp_path, monkeypatch, caplog
):
    data_dir = tmp_path / "payments"
    manager = PaymentManager(str(data_dir))
    payment = PaymentRecord(
        payment_hash="validhash",
        payment_request="lnvalid",
        amount=10,
        status="succeeded",
        type="payment",
    )
    manager.add_payment(payment)
    state_file = data_dir / "payments.json"
    original = state_file.read_bytes()
    expected = json.dumps({"validhash": asdict(payment)}, indent=2).encode()
    assert original == expected

    def failing_dump(*args, **kwargs):
        raise OSError("simulated write failure")

    with monkeypatch.context() as patch:
        patch.setattr(payment_mod.json, "dump", failing_dump)
        with caplog.at_level(logging.ERROR):
            manager.save_payments()

    assert state_file.read_bytes() == original
    assert "simulated write failure" in caplog.text
    assert [path.name for path in data_dir.iterdir()] == ["payments.json"]

    manager.save_payments()

    assert state_file.read_bytes() == original


def test_lightweight_manifest_loader_skips_bad_entry_and_loads_valid_entry(tmp_path):
    backup_dir = tmp_path / "backups"
    backup_payload = tmp_path / "valid-backup.gz"
    backup_payload.write_bytes(b"backup")
    valid_entry = {
        "path": str(backup_payload),
        "timestamp": 1.0,
        "size_bytes": 1,
        "backup_type": "manual",
    }
    backup_dir.mkdir()
    (backup_dir / "backup_manifest.json").write_text(
        json.dumps({"backups": [None, valid_entry]}),
        encoding="utf-8",
    )

    manager = LightweightBackupManager(str(backup_dir))

    assert [backup.path for backup in manager.backups] == [str(backup_payload)]
    assert manager.dropped_entry_count == 1
    assert manager._load_manifest() == 1


def test_disaster_recovery_metadata_loader_skips_bad_entry_and_loads_valid_entry(
    tmp_path,
):
    backup_root = tmp_path / "disaster-recovery"
    backup_archive = tmp_path / "valid-backup.tar.gz"
    backup_archive.write_bytes(b"backup")
    valid_entry = {
        "backup_id": "valid",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "backup_type": "full",
        "status": "completed",
        "size_bytes": 1,
        "file_count": 1,
        "checksum": "checksum",
        "source_paths": [],
        "backup_path": str(backup_archive),
        "duration_seconds": 0.1,
    }
    backup_root.mkdir()
    (backup_root / "backups.json").write_text(
        json.dumps({"backups": [None, valid_entry]}),
        encoding="utf-8",
    )

    system = DisasterRecoverySystem(str(backup_root))

    assert [backup.backup_id for backup in system.list_backups()] == ["valid"]
    assert system.dropped_entry_count == 1
    assert system._load_metadata() == 1


def _channel_entry(channel_id="valid-channel"):
    return {
        "channel_id": channel_id,
        "remote_pubkey": "02" + "a" * 64,
        "capacity_sats": 100000,
        "local_balance_sats": 50000,
        "remote_balance_sats": 50000,
        "state": "active",
        "private": False,
        "created_at": 1.0,
        "updated_at": 1.0,
    }


def test_channel_loader_skips_bad_entry_and_save_preserves_valid_entries(tmp_path):
    data_dir = tmp_path / "channels"
    data_dir.mkdir()
    valid_channel = _channel_entry()
    wrong_type_channel = _channel_entry("wrong-type")
    wrong_type_channel["capacity_sats"] = "100000"
    (data_dir / "channels.json").write_text(
        json.dumps(
            {
                "bad": None,
                "wrong-type": wrong_type_channel,
                "valid": valid_channel,
            }
        ),
        encoding="utf-8",
    )

    manager = ChannelManager(str(data_dir))

    assert set(manager.channels) == {"valid"}
    assert manager.dropped_entry_count == 2
    assert manager._load_channels() == 2

    manager.add_channel("new-channel", "02" + "b" * 64, 10, 5, 5)

    stored = json.loads((data_dir / "channels.json").read_text(encoding="utf-8"))
    assert set(stored) == {"valid", "new-channel"}
    assert stored["valid"]["capacity_sats"] == 100000


def _htlc_entry(htlc_id, amount_sats=2000, direction="outgoing"):
    return {
        "htlc_id": htlc_id,
        "payment_hash": hashlib.sha256(htlc_id.encode("utf-8")).hexdigest(),
        "amount_sats": amount_sats,
        "cltv_expiry": 750144,
        "state": "pending",
        "channel_id": "chan",
        "direction": direction,
        "created_at": 1.0,
        "preimage": None,
        "settled_at": None,
    }


def test_htlc_loader_skips_bad_entry_and_save_preserves_valid_entries(tmp_path):
    data_dir = tmp_path / "htlcs"
    data_dir.mkdir()
    valid_htlc = _htlc_entry("valid")
    wrong_type_htlc = _htlc_entry("wrong-type")
    wrong_type_htlc["amount_sats"] = "2000"
    (data_dir / "htlcs.json").write_text(
        json.dumps({"bad": None, "wrong-type": wrong_type_htlc, "valid": valid_htlc}),
        encoding="utf-8",
    )

    manager = HTLCManager(str(data_dir))

    assert set(manager.htlcs) == {"valid"}
    assert manager.dropped_entry_count == 2
    assert manager._load_htlcs() == 2

    created = manager.create_htlc("c" * 64, 2000, "chan2", "outgoing")

    stored = json.loads((data_dir / "htlcs.json").read_text(encoding="utf-8"))
    assert set(stored) == {"valid", created.htlc_id}
    assert stored["valid"]["amount_sats"] == 2000


@pytest.mark.parametrize(
    "invalid_entry",
    [
        _htlc_entry("too-small", amount_sats=999),
        _htlc_entry("too-large", amount_sats=(21000000 * 100000000) + 1),
        _htlc_entry("bad-direction", direction="sideways"),
    ],
)
def test_htlc_loader_applies_creation_value_invariants(tmp_path, invalid_entry):
    data_dir = tmp_path / "htlcs"
    data_dir.mkdir()
    valid = _htlc_entry("valid")
    minimum = _htlc_entry("minimum", amount_sats=1000)
    maximum = _htlc_entry("maximum", amount_sats=21000000 * 100000000)
    entries = {
        invalid_entry["htlc_id"]: invalid_entry,
        "valid": valid,
        "minimum": minimum,
        "maximum": maximum,
    }
    (data_dir / "htlcs.json").write_text(json.dumps(entries), encoding="utf-8")

    manager = HTLCManager(str(data_dir))

    assert set(manager.htlcs) == {"valid", "minimum", "maximum"}
    assert manager.dropped_entry_count == 1
    assert invalid_entry["htlc_id"] not in manager.htlcs


def test_htlc_creation_value_invariants_remain_rejected(tmp_path):
    manager = HTLCManager(str(tmp_path))

    assert manager.create_htlc("a" * 64, 999, "chan", "outgoing") is None
    assert manager.create_htlc("b" * 64, 2000, "chan", "sideways") is None
    assert manager.create_htlc("c" * 64, 1000, "chan", "incoming") is not None


def test_watchtower_loader_skips_bad_channel_and_alert_entries(tmp_path):
    data_dir = tmp_path / "watchtower"
    data_dir.mkdir()
    valid_channel = {
        "channel_id": "valid",
        "local_balance": 1,
        "remote_balance": 2,
        "commitment_number": 3,
        "last_update": 1.0,
        "node_pubkey": "node",
        "is_active": True,
    }
    wrong_type_channel = dict(valid_channel, channel_id="wrong-type")
    wrong_type_channel["local_balance"] = "1"
    valid_alert = {
        "channel_id": "valid",
        "alert_type": "old_state",
        "severity": "high",
        "description": "x",
        "detected_at": 1.0,
        "block_height": 1,
        "tx_id": None,
        "resolved": False,
    }
    wrong_type_alert = dict(valid_alert, block_height="1")
    (data_dir / "watched_channels.json").write_text(
        json.dumps(
            {"bad": None, "wrong-type": wrong_type_channel, "valid": valid_channel}
        ),
        encoding="utf-8",
    )
    (data_dir / "watchtower_alerts.json").write_text(
        json.dumps([None, wrong_type_alert, valid_alert]),
        encoding="utf-8",
    )

    watchtower = LightningWatchtower(str(data_dir))

    assert set(watchtower.monitored_channels) == {"valid"}
    assert len(watchtower.alerts) == 1
    assert watchtower.alerts[0].channel_id == "valid"
    assert watchtower.dropped_channel_count == 2
    assert watchtower.dropped_alert_count == 2
    assert watchtower.dropped_entry_count == 4

    watchtower.update_channel_state("valid", 1, 2, 4)

    stored_channels = json.loads(
        (data_dir / "watched_channels.json").read_text(encoding="utf-8")
    )
    stored_alerts = json.loads(
        (data_dir / "watchtower_alerts.json").read_text(encoding="utf-8")
    )
    assert set(stored_channels) == {"valid"}
    assert len(stored_alerts) == 1
    assert stored_alerts[0]["channel_id"] == "valid"


def _route_entry(route_id="valid", hops=None):
    if hops is None:
        hops = []
    return {
        "route_id": route_id,
        "hops": hops,
        "total_amount_sats": 1,
        "total_fee_sats": 0,
        "total_delay_blocks": 0,
        "success_probability": 1.0,
        "created_at": 1.0,
        "strategy": "balanced",
    }


def test_routing_loader_skips_bad_route_and_node_entries(tmp_path):
    data_dir = tmp_path / "routing"
    data_dir.mkdir()
    valid_hop = {
        "channel_id": "chan",
        "node_pubkey": "node",
        "amount_sats": 1,
        "fee_sats": 0,
        "delay_blocks": 6,
        "probability": 1.0,
    }
    valid_route = _route_entry("valid", [valid_hop])
    bad_nested_route = _route_entry("bad-nested", [dict(valid_hop, amount_sats="1")])
    wrong_type_route = _route_entry("wrong-type")
    wrong_type_route["total_amount_sats"] = "1"
    valid_node = {
        "pubkey": "valid",
        "alias": "valid",
        "channels": [],
        "last_seen": 1.0,
        "reliability_score": 1.0,
        "avg_fee_rate": 0.0,
    }
    wrong_type_node = dict(valid_node, pubkey="wrong-type")
    wrong_type_node["channels"] = "chan"
    (data_dir / "routes.json").write_text(
        json.dumps(
            {
                "bad": None,
                "bad-nested": bad_nested_route,
                "wrong-type": wrong_type_route,
                "valid": valid_route,
            }
        ),
        encoding="utf-8",
    )
    (data_dir / "network_nodes.json").write_text(
        json.dumps({"bad": None, "wrong-type": wrong_type_node, "valid": valid_node}),
        encoding="utf-8",
    )

    manager = RoutingManager(str(data_dir))

    assert set(manager.routes) == {"valid"}
    assert len(manager.routes["valid"].hops) == 1
    assert set(manager.nodes) == {"valid"}
    assert manager.dropped_route_count == 3
    assert manager.dropped_node_count == 2
    assert manager.dropped_entry_count == 5


def _payment_entry(payment_hash, amount=10, fees=0):
    return {
        "payment_hash": payment_hash,
        "payment_request": f"ln{payment_hash}",
        "amount": amount,
        "status": "succeeded",
        "type": "payment",
        "memo": "",
        "fees": fees,
        "created_at": 1.0,
        "settled_at": 2.0,
    }


def test_payment_loader_drops_invalid_numeric_values(tmp_path):
    data_dir = tmp_path / "payments"
    data_dir.mkdir()
    entries = {
        "validhash": _payment_entry("validhash", amount=10, fees=1),
        "amount-none": _payment_entry("amount-none", amount=None),
        "amount-string": _payment_entry("amount-string", amount="10"),
        "amount-nan": _payment_entry("amount-nan", amount=float("nan")),
        "amount-inf": _payment_entry("amount-inf", amount=float("inf")),
        "amount-bool": _payment_entry("amount-bool", amount=True),
        "amount-float": _payment_entry("amount-float", amount=2.5),
        "fees-none": _payment_entry("fees-none", fees=None),
        "fees-string": _payment_entry("fees-string", fees="1"),
        "fees-nan": _payment_entry("fees-nan", fees=float("nan")),
        "fees-inf": _payment_entry("fees-inf", fees=float("inf")),
        "fees-bool": _payment_entry("fees-bool", fees=False),
        "fees-float": _payment_entry("fees-float", fees=0.5),
    }
    (data_dir / "payments.json").write_text(json.dumps(entries), encoding="utf-8")

    manager = PaymentManager(str(data_dir))

    assert set(manager.payments) == {"validhash"}
    assert manager.dropped_entry_count == 12
    assert manager.get_payment_stats()["total_sent_amount"] == 10
    assert manager.get_payment_stats()["total_fees_paid"] == 1


@pytest.mark.parametrize("field", ["amount", "fees"])
@pytest.mark.parametrize(
    "value",
    [None, "10", True, 2.5, float("nan"), float("inf"), float("-inf")],
)
def test_payment_manager_rejects_invalid_numeric_values_on_add(tmp_path, field, value):
    manager = PaymentManager(str(tmp_path))
    payment = PaymentRecord(
        payment_hash="validhash",
        payment_request="lnvalid",
        amount=10,
        status="succeeded",
        type="payment",
        fees=1,
        created_at=1.0,
    )
    setattr(payment, field, value)

    with pytest.raises(ValueError, match=field):
        manager.add_payment(payment)

    assert "validhash" not in manager.payments
    assert not (tmp_path / "payments.json").exists()


def test_payment_manager_preserves_valid_numeric_stats(tmp_path):
    manager = PaymentManager(str(tmp_path))
    manager.add_payment(
        PaymentRecord(
            payment_hash="paymenthash",
            payment_request="lnpayment",
            amount=100,
            status="succeeded",
            type="payment",
            fees=2,
            created_at=1.0,
        )
    )
    manager.add_payment(
        PaymentRecord(
            payment_hash="invoicehash",
            payment_request="lninvoice",
            amount=3,
            status="succeeded",
            type="invoice",
            fees=0,
            created_at=2.0,
        )
    )
    manager.add_payment(
        PaymentRecord(
            payment_hash="failedhash",
            payment_request="lnfailed",
            amount=75,
            status="failed",
            type="payment",
            fees=0,
            created_at=3.0,
        )
    )

    assert manager.get_payment_stats() == {
        "total_payments": 3,
        "total_invoices": 1,
        "total_sent": 2,
        "total_sent_amount": 100,
        "total_received_amount": 3,
        "total_fees_paid": 2,
        "success_rate": 0.5,
    }


def test_payment_manager_accepts_large_integer_amounts(tmp_path):
    large_amount = 10**1000
    manager = PaymentManager(str(tmp_path))
    manager.add_payment(
        PaymentRecord(
            payment_hash="largehash",
            payment_request="lnlarge",
            amount=large_amount,
            status="succeeded",
            type="payment",
            fees=0,
            created_at=1.0,
        )
    )

    assert manager.get_payment_stats()["total_sent_amount"] == large_amount
