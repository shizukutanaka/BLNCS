"""Regression tests for database backup restoration in blncs_main."""

import sqlite3
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import blncs_main


@pytest.fixture
def backup_args():
    return SimpleNamespace(
        auto=None,
        create=False,
        list=False,
        restore=True,
        cleanup=False,
        file=None,
        keep=None,
    )


def _config_for(db_path):
    class Config:
        def get(self, key, default=None):
            if key == "database.path":
                return str(db_path)
            return default

    return Config()


def test_restore_rejects_non_sqlite_backup_without_replacing_active_db(
    tmp_path, monkeypatch, capsys, backup_args
):
    monkeypatch.chdir(tmp_path)
    active_db = tmp_path / "active.db"
    original_bytes = b"active-database-image"
    active_db.write_bytes(original_bytes)
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    invalid_backup = backup_dir / "invalid.db"
    invalid_backup.write_text("not a sqlite database\n", encoding="utf-8")
    backup_args.file = invalid_backup.name

    blncs_main.cmd_backup(backup_args, _config_for(active_db), Mock())

    assert active_db.read_bytes() == original_bytes
    assert "not a valid SQLite" in capsys.readouterr().out


def test_restore_accepts_valid_sqlite_backup(tmp_path, monkeypatch, backup_args):
    monkeypatch.chdir(tmp_path)
    active_db = tmp_path / "active.db"
    active_db.write_bytes(b"old-active-database")
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    valid_backup = backup_dir / "valid.db"
    with sqlite3.connect(valid_backup) as conn:
        conn.execute("CREATE TABLE restore_check (value TEXT)")
        conn.execute("INSERT INTO restore_check VALUES ('restored')")
    backup_args.file = valid_backup.name

    blncs_main.cmd_backup(backup_args, _config_for(active_db), Mock())

    with sqlite3.connect(active_db) as conn:
        assert conn.execute("SELECT value FROM restore_check").fetchone() == (
            "restored",
        )
