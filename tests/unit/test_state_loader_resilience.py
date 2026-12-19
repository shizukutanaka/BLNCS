"""Regression tests for resilient loading of JSON state files."""

import json
import logging
from dataclasses import asdict

import pytest

import blncs.lightning.invoice_manager as invoice_mod
import blncs.lightning.payment_manager as payment_mod
from blncs.core.disaster_recovery import DisasterRecoverySystem
from blncs.lightning.invoice_manager import InvoiceManager
from blncs.lightning.payment_manager import PaymentManager, PaymentRecord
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
