import logging
from pathlib import Path
from unittest.mock import patch
from unittest.mock import AsyncMock

from minisweagent.security.indexing import IndexCoordinator


def test_index_coordinator_creates_snapshot_then_detects_change(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('v1')\n", encoding="utf-8")

    coordinator = IndexCoordinator()
    first = coordinator.ensure_index(tmp_path)
    app_file.write_text("print('v2')\n", encoding="utf-8")
    second = coordinator.ensure_index(tmp_path)

    assert first.created is True
    assert first.updated is True
    assert second.exists is True
    assert second.updated is True
    assert "app.py" in second.changed_files


def test_index_coordinator_skips_mvs_when_snapshot_is_unchanged(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('v1')\n", encoding="utf-8")

    coordinator = IndexCoordinator()
    coordinator.ensure_index(tmp_path)

    with patch.object(coordinator, "_try_mvs_index", return_value={"ok": True}) as try_mvs:
        status = coordinator.ensure_index(tmp_path)

    assert status.updated is False
    assert status.metadata["forced"] is False
    try_mvs.assert_not_called()


def test_index_coordinator_force_triggers_mvs_without_snapshot_changes(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('v1')\n", encoding="utf-8")

    coordinator = IndexCoordinator()
    coordinator.ensure_index(tmp_path)

    with patch.object(coordinator, "_try_mvs_index", return_value={"ok": True}) as try_mvs:
        status = coordinator.ensure_index(tmp_path, force=True)

    assert status.updated is False
    assert status.backend == "mvs"
    assert status.metadata["mvs_active"] is True
    assert status.metadata["forced"] is True
    try_mvs.assert_called_once_with(tmp_path, force=True)


def test_index_coordinator_excludes_system_directories_from_snapshot(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('v1')\n", encoding="utf-8")

    mini_swe_file = tmp_path / ".mini-swe-agent" / "security-index.json"
    mini_swe_file.parent.mkdir(parents=True, exist_ok=True)
    mini_swe_file.write_text("{}", encoding="utf-8")

    mvs_file = tmp_path / ".mcp-vector-search" / "config.json"
    mvs_file.parent.mkdir(parents=True, exist_ok=True)
    mvs_file.write_text("{}", encoding="utf-8")

    coordinator = IndexCoordinator()
    status = coordinator.ensure_index(tmp_path)
    snapshot = coordinator._load_snapshot(tmp_path / ".mini-swe-agent" / "security-index.json")

    assert status.indexed_files == 1
    assert snapshot is not None
    assert "app.py" in snapshot["files"]
    assert ".mini-swe-agent/security-index.json" not in snapshot["files"]
    assert ".mcp-vector-search/config.json" not in snapshot["files"]


def test_index_coordinator_docker_exec_uses_container_indexing():
    coordinator = IndexCoordinator(mvs_mode="docker_exec", execution_env=object())
    mock_client = AsyncMock()
    mock_client.ensure_indexed = AsyncMock(
        return_value={"ok": True, "status": "success", "files_processed": 17, "chunks_indexed": 42}
    )

    with patch("minisweagent.security.backends.mvs_client.create_mvs_client", return_value=mock_client):
        status = coordinator.ensure_index(Path("/src/njs"), force=True)

    assert status.backend == "mvs"
    assert status.indexed_files == 17
    assert status.snapshot_path == ""
    assert status.metadata["container_mode"] is True
    assert status.metadata["chunks_indexed"] == 42
    assert status.metadata["mvs_status"] == "success"
    mock_client.ensure_indexed.assert_called_once()


def test_index_coordinator_logs_mvs_refresh_as_run_delta(caplog):
    coordinator = IndexCoordinator(mvs_mode="rpc_server", execution_env=object())
    mock_client = AsyncMock()
    mock_client.ensure_indexed = AsyncMock(
        return_value={"ok": True, "result": {"status": "success", "files_processed": 1, "chunks_indexed": 1}}
    )

    caplog.set_level(logging.INFO, logger="security.indexing")
    with patch("minisweagent.security.backends.mvs_client.create_mvs_client", return_value=mock_client):
        coordinator._try_mvs_index(Path("/src/njs"), force=False)

    log_text = caplog.text.replace("\\", "/")
    assert "RPC MVS incremental refresh for /src/njs" in log_text
    assert "1 files processed this run, 1 chunks updated this run" in caplog.text
    assert "force=False" in caplog.text
    assert "MVS indexing complete" not in caplog.text


def test_index_coordinator_detects_c_for_mixed_native_repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "scripts").mkdir()
    for idx in range(3):
        (tmp_path / "src" / f"file_{idx}.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
        (tmp_path / "src" / f"file_{idx}.h").write_text("int main(void);\n", encoding="utf-8")
        (tmp_path / "scripts" / f"file_{idx}.js").write_text("console.log('ok')\n", encoding="utf-8")

    coordinator = IndexCoordinator()

    result = coordinator._detect_joern_language(tmp_path)

    assert result["language"] == "c"
    assert "c_score" in result["reason"]


def test_index_coordinator_treats_mixed_ruby_c_repo_as_ambiguous(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "lib").mkdir()
    for idx in range(6):
        (tmp_path / "src" / f"file_{idx}.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    for idx in range(3):
        (tmp_path / "src" / f"file_{idx}.h").write_text("int main(void);\n", encoding="utf-8")
    for idx in range(8):
        (tmp_path / "lib" / f"file_{idx}.rb").write_text("puts 'ok'\n", encoding="utf-8")

    coordinator = IndexCoordinator()

    result = coordinator._detect_joern_language(tmp_path)

    assert result["language"] == ""
    assert result["reason"] == "ambiguous_language_mix"


def test_index_coordinator_exposes_joern_language_metadata(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('hi')\n", encoding="utf-8")

    coordinator = IndexCoordinator(joern_enabled=True)
    with patch.object(coordinator, "_try_mvs_index", return_value={"ok": False, "error": "mvs_unavailable"}):
        with patch.object(
            coordinator,
            "_try_joern_index",
            return_value={
                "ok": True,
                "status": "ready",
                "cpg_path": "/tmp/cpg.bin",
                "cache_key": "abc",
                "file_count": 12,
                "method_count": 34,
                "call_count": 56,
                "language": "NEWC",
                "requested_language": "c",
                "language_reason": "c_score=15;next_best=3",
            },
        ):
            status = coordinator.ensure_index(tmp_path, force=True)

    assert status.metadata["joern_language"] == "NEWC"
    assert status.metadata["joern_requested_language"] == "c"
    assert status.metadata["joern_language_reason"] == "c_score=15;next_best=3"


def test_index_coordinator_skips_host_language_detection_for_docker_exec(tmp_path):
    coordinator = IndexCoordinator(joern_enabled=True, joern_mode="docker_exec", execution_env=object())

    with (
        patch.object(coordinator, "_try_mvs_index", return_value={"ok": False, "error": "mvs_unavailable"}),
        patch.object(coordinator, "_detect_joern_language") as detect_language,
        patch("minisweagent.security.backends.joern_client.create_joern_client") as create_client,
    ):
        create_client.return_value.ensure_indexed = AsyncMock(
            return_value={
                "ok": False,
                "status": "degraded",
                "cpg_path": "/tmp/cpg.bin",
                "health_ok": False,
                "health_phase": "empty_graph",
                "file_count": 0,
                "method_count": 0,
                "call_count": 0,
                "requested_language": "c",
                "language_reason": "c_score=390;next_best=174",
            }
        )
        coordinator.ensure_index(tmp_path, force=True)

    detect_language.assert_not_called()
    assert create_client.call_args.kwargs["joern_language"] == ""
