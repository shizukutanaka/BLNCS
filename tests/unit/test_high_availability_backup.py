"""Regression tests for high-availability backup execution."""

from blncs.core.high_availability_system import (
    BackupJob,
    BackupType,
    IntelligentBackupManager,
)


def test_backup_with_only_missing_sources_is_not_reported_successful(tmp_path):
    manager = IntelligentBackupManager(str(tmp_path / "backups"))
    job = BackupJob(
        job_id="missing-sources",
        backup_type=BackupType.FULL,
        source_paths=[str(tmp_path / "does-not-exist")],
        destination_path=str(tmp_path / "destination"),
    )
    manager.create_backup_job(job)

    assert not manager.execute_backup("missing-sources")
    assert manager.backup_history[-1]["success"] is False
    assert list((tmp_path / "backups").iterdir()) == []
