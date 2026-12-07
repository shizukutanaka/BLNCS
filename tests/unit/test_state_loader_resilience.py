"""Regression tests for resilient loading of JSON state files."""

import json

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
