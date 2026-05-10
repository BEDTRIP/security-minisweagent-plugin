"""Tests for MvsClient and the MVS-backed retrieval/trace tools."""

from __future__ import annotations

import asyncio
import importlib.util
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from minisweagent.security.backends.container_mvs_client import DockerExecMvsClient
from minisweagent.security.backends.mvs_client import (
    MvsClient,
    create_mvs_client,
    mvs_host_project_root_available,
)
from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.models import SecurityEvidence

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_fake_search_result(
    content: str = "def run():\n    pass",
    file_path: str = "app.py",
    start_line: int = 1,
    end_line: int = 5,
    similarity_score: float = 0.85,
    function_name: str | None = "run",
    class_name: str | None = None,
    language: str = "python",
    chunk_type: str = "function",
) -> MagicMock:
    result = MagicMock()
    result.content = content
    result.file_path = Path(file_path)
    result.start_line = start_line
    result.end_line = end_line
    result.similarity_score = similarity_score
    result.function_name = function_name
    result.class_name = class_name
    result.language = language
    result.chunk_type = chunk_type
    return result


class _DummyDockerEnv:
    def __init__(self):
        self.commands: list[tuple[str, str, int | None]] = []

    def execute_internal(self, command: str, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
        self.commands.append((command, cwd, timeout))
        return {
            "output": "__MSWEA_MVS_JSON_START__\n"
            + json.dumps({"ok": True, "results": []})
            + "\n__MSWEA_MVS_JSON_END__\n",
            "returncode": 0,
            "exception_info": "",
        }


# ---------------------------------------------------------------------------
# mvs_host_project_root_available
# ---------------------------------------------------------------------------


def test_mvs_host_project_root_available(tmp_path):
    assert mvs_host_project_root_available(tmp_path) is True
    assert mvs_host_project_root_available(tmp_path / "nonexistent") is False


# ---------------------------------------------------------------------------
# MvsClient.is_available
# ---------------------------------------------------------------------------


def test_mvs_client_is_available_returns_bool(tmp_path):
    result = MvsClient.is_available(mvs_repo_path=tmp_path)
    assert isinstance(result, bool)


def test_create_mvs_client_uses_docker_exec_client(tmp_path):
    env = _DummyDockerEnv()
    client = create_mvs_client(tmp_path, mvs_mode="docker_exec", execution_env=env)
    assert isinstance(client, DockerExecMvsClient)


def test_container_mvs_bootstrap_uses_target_runtime_cache(tmp_path):
    env = _DummyDockerEnv()
    client = DockerExecMvsClient(
        tmp_path,
        execution_env=env,
        container_repo_path="/opt/mcp-vector-search",
        container_runtime_path="/opt/mvs-python",
    )
    script = client._bootstrap_script()
    assert "-m\", \"venv\"" in script or '"-m", "venv"' in script
    assert "/opt/mvs-python" in script
    assert "download.pytorch.org/whl/cpu" in script
    assert 'repo_path / "pyproject.toml"' in script


def test_runner_ensure_mvs_runtime_volume_prepares_prefetched_runtime():
    runner_path = Path(__file__).resolve().parents[3] / "SEC-bench" / "secb" / "runners" / "minisweagent.py"
    spec = importlib.util.spec_from_file_location("secb_runner_minisweagent", runner_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)

    config = {
        "docker": {"executable": "docker"},
        "minisweagent": {
            "mvs_mode": "docker_exec",
            "mvs_runtime_image": "minisweagent-mvs-runtime:py312",
            "mvs_runtime_volume": "mvs-runtime",
            "mvs_container_runtime_path": "/opt/mvs-python",
        },
    }

    with patch.object(module, "_docker_volume_exists", return_value=False):
        with patch.object(module, "_ensure_docker_volume") as ensure_volume:
            with patch.object(module.subprocess, "run") as mock_run:
                mock_run.return_value.returncode = 0
                mock_run.return_value.stdout = "runtime-populated"
                mock_run.return_value.stderr = ""
                module._ensure_mvs_runtime_volume(config)

    ensure_volume.assert_called_once_with("docker", "mvs-runtime")
    sync_command = mock_run.call_args.args[0][-1]
    assert "src='/opt/mvs-python'" in sync_command
    assert ".mvs-runtime-layout-v2" in sync_command
    assert "mvs runtime image is stale or incomplete" in sync_command
    assert 'cp -a "$src"/. "$dst"/;' in sync_command


def test_container_mvs_invoke_exports_pythonpath(tmp_path):
    env = _DummyDockerEnv()
    client = DockerExecMvsClient(
        tmp_path,
        execution_env=env,
        container_runtime_path="/opt/mvs-python",
    )

    asyncio.run(client._invoke("print('hello')"))

    assert env.commands
    command, cwd, timeout = env.commands[-1]
    assert "PYTHONPATH=/opt/mcp-vector-search/src:$PYTHONPATH" in command
    assert "/opt/mvs-python/bin/python" in command


def test_container_mvs_invoke_logs_operation_context_on_failure(tmp_path, caplog):
    class _FailingEnv(_DummyDockerEnv):
        def execute_internal(self, command: str, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
            self.commands.append((command, cwd, timeout))
            return {
                "output": "__MSWEA_MVS_JSON_START__\n"
                + json.dumps(
                    {
                        "error": "Similar search failed: index missing",
                        "resolved_path": "/src/project/src/app.py",
                        "file_exists": False,
                    }
                )
                + "\n__MSWEA_MVS_JSON_END__\n",
                "returncode": 1,
                "exception_info": "",
            }

    env = _FailingEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    with caplog.at_level("WARNING"):
        payload = asyncio.run(
            client._invoke(
                "print('hello')",
                op_name="search_similar",
                context={"file_path": "src/app.py", "limit": 8},
            )
        )

    assert payload is not None
    assert payload["error"] == "Similar search failed: index missing"
    assert "Container MVS search_similar failed" in caplog.text
    assert "file_path='src/app.py'" in caplog.text
    assert "resolved_path=/src/project/src/app.py" in caplog.text
    assert "file_exists=False" in caplog.text


def test_container_mvs_invoke_uses_traceback_tail_as_search_similar_detail(tmp_path):
    class _FailingEnv(_DummyDockerEnv):
        def execute_internal(self, command: str, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
            self.commands.append((command, cwd, timeout))
            return {
                "output": "__MSWEA_MVS_JSON_START__\n"
                + json.dumps(
                    {
                        "error": "Similar search failed:",
                        "resolved_path": "/src/project/src/app.py",
                        "file_exists": True,
                        "traceback": "Traceback (most recent call last):\nValueError: index missing for project",
                    }
                )
                + "\n__MSWEA_MVS_JSON_END__\n",
                "returncode": 1,
                "exception_info": "",
            }

    env = _FailingEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    payload = asyncio.run(
        client._invoke(
            "print('hello')",
            op_name="search_similar",
            context={"file_path": "src/app.py", "function_name": "run", "limit": 8},
        )
    )

    assert payload is not None
    assert payload["detail"] == "ValueError: index missing for project"
    assert payload["error"] == "Similar search failed: ValueError: index missing for project"


def test_container_mvs_invoke_does_not_promote_mmr_noise_as_search_similar_detail(tmp_path):
    class _FailingEnv(_DummyDockerEnv):
        def execute_internal(self, command: str, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
            self.commands.append((command, cwd, timeout))
            return {
                "output": "__MSWEA_MVS_JSON_START__\n"
                + json.dumps(
                    {
                        "error": "Similar search failed:",
                        "resolved_path": "/src/project/src/app.py",
                        "file_exists": True,
                        "raw_output_excerpt": [
                            "MMR reranking complete: selected 8 from 24 candidates",
                            "selected 8 diverse results from 24 candidates",
                        ],
                    }
                )
                + "\n__MSWEA_MVS_JSON_END__\n",
                "returncode": 1,
                "exception_info": "",
            }

    env = _FailingEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    payload = asyncio.run(
        client._invoke(
            "print('hello')",
            op_name="search_similar",
            context={"file_path": "src/app.py", "function_name": "run", "limit": 8},
        )
    )

    assert payload is not None
    assert payload.get("detail", "") == ""
    assert payload["error"] == "Similar search failed:"


def test_container_mvs_invoke_does_not_promote_runtime_noise_to_error_on_success(tmp_path):
    class _NoisyEnv(_DummyDockerEnv):
        def execute_internal(self, command: str, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
            self.commands.append((command, cwd, timeout))
            return {
                "output": (
                    "2026-04-10 17:56:50.406 | DEBUG | CUDA not available: PyTorch installed without CUDA support.\n"
                    "2026-04-10 17:56:50.407 | INFO | Using CPU backend (no GPU acceleration)\n"
                    "__MSWEA_MVS_JSON_START__\n"
                    + json.dumps({"results": [], "resolved_path": "/src/project/src/app.py", "file_exists": True})
                    + "\n__MSWEA_MVS_JSON_END__\n"
                ),
                "returncode": 0,
                "exception_info": "",
            }

    env = _NoisyEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    payload = asyncio.run(
        client._invoke(
            "print('hello')",
            op_name="search_similar",
            context={"file_path": "src/app.py", "function_name": "run", "limit": 8},
        )
    )

    assert payload is not None
    assert payload["status"] == "ready"
    assert payload["ok"] is True
    assert payload.get("error", "") == ""
    assert payload.get("detail", "") == ""


def test_container_mvs_invoke_returns_missing_payload_failure_when_command_outputs_no_json(tmp_path, caplog):
    class _FailingEnv(_DummyDockerEnv):
        def execute_internal(self, command: str, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
            self.commands.append((command, cwd, timeout))
            return {
                "output": "similarity backend crashed before emitting payload\ntrace line\n",
                "returncode": 1,
                "exception_info": "",
            }

    env = _FailingEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    with caplog.at_level("WARNING"):
        payload = asyncio.run(
            client._invoke(
                "print('hello')",
                op_name="search_similar",
                context={"file_path": "src/app.py", "function_name": "run", "limit": 8},
            )
        )

    assert payload is not None
    assert payload["error"] == "missing_json_payload"
    assert payload["error_kind"] == "missing_payload"
    assert payload["operation"] == "search_similar"
    assert payload["raw_output_excerpt"]
    assert "Container MVS search_similar failed" in caplog.text


def test_container_mvs_search_similar_uses_explicit_timeout(tmp_path):
    env = _DummyDockerEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env, search_timeout=37)

    asyncio.run(client.search_similar("src/app.py", function_name="run"))

    assert env.commands
    assert env.commands[-1][2] == 37


def test_container_mvs_search_code_uses_explicit_timeout(tmp_path):
    env = _DummyDockerEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env, search_timeout=77)

    asyncio.run(client.search_code("needle", limit=4, search_mode="hybrid"))

    assert env.commands
    assert env.commands[-1][2] == 77


def test_container_mvs_invoke_classifies_timeout_failures(tmp_path):
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {
                "returncode": -1,
                "output": "",
                "exception_info": "An error occurred while executing the command: timed out after 30 seconds",
                "extra": {"exception_type": "TimeoutExpired", "exception": "timed out after 30 seconds"},
            },
        },
    )()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    payload = asyncio.run(
        client._invoke("echo test", timeout=30, op_name="search_code", context={"query": "x", "limit": 4})
    )

    assert payload is not None
    assert payload["status"] == "timeout"
    assert payload["error_kind"] == "timeout"
    assert "timed out" in payload["error"].lower()


def test_container_mvs_timeout_warning_suppresses_docker_command_and_runtime_noise(tmp_path, caplog):
    command_repr = "Command '['docker', 'exec', '-w', '/src/mruby', 'container', 'bash', '-lc', 'script']'"

    class _TimeoutEnv(_DummyDockerEnv):
        def execute_internal(self, command: str, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
            self.commands.append((command, cwd, timeout))
            return {
                "returncode": -1,
                "output": (
                    "2026-04-26 11:30:55.092 | DEBUG | CUDA not available: PyTorch installed without CUDA support.\n"
                    "2026-04-26 11:30:55.093 | INFO | Using CPU backend (no GPU acceleration)\n"
                ),
                "exception_info": f"An error occurred while executing the command: {command_repr} timed out after 180 seconds",
                "extra": {
                    "exception_type": "TimeoutExpired",
                    "exception": f"{command_repr} timed out after 180 seconds",
                },
            }

    env = _TimeoutEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    with caplog.at_level("WARNING"):
        payload = asyncio.run(
            client._invoke(
                "echo test",
                timeout=180,
                op_name="search_code",
                context={"query": "prepare_singleton_class", "limit": 8, "search_mode": "hybrid"},
            )
        )

    assert payload is not None
    assert payload["status"] == "timeout"
    assert payload["error_kind"] == "timeout"
    assert payload["error"] == "TimeoutError: command timed out after 180 seconds"
    assert "Command '['docker'" in payload["raw_error"]
    assert "Command '['docker'" not in caplog.text
    assert "CUDA not available" not in caplog.text
    assert "Using CPU backend" not in caplog.text


def test_retrieval_backend_status_preserves_mvs_diagnostic_details(tmp_path):
    backend = RetrievalBackend()
    client = MvsClient(tmp_path)
    client._record_operation_status(
        "search_similar",
        ok=False,
        status="error",
        error="Similar search failed: ValueError: index missing for project",
        error_kind="command_failed",
        context={
            "file_path": "src/app.py",
            "detail": "ValueError: index missing for project",
            "resolved_path": "/src/project/src/app.py",
            "file_exists": True,
        },
    )
    backend._mvs_client = client

    status = backend.get_mvs_operation_status(tmp_path, "search_similar")

    assert status is not None
    assert status["detail"] == "ValueError: index missing for project"
    assert status["resolved_path"] == "/src/project/src/app.py"
    assert status["file_exists"] is True


# ---------------------------------------------------------------------------
# MvsClient._result_to_evidence
# ---------------------------------------------------------------------------


def test_result_to_evidence_basic(tmp_path):
    client = MvsClient(tmp_path)
    fake = _make_fake_search_result(file_path="src/views.py", function_name="handle_request")
    evidence = client._result_to_evidence(fake)

    assert isinstance(evidence, SecurityEvidence)
    assert evidence.source == "mvs"
    assert evidence.kind == "chunk"
    assert "views.py" in evidence.summary
    assert "handle_request" in evidence.summary
    assert evidence.file_path == "src/views.py"
    assert evidence.symbol == "handle_request"
    assert evidence.score == pytest.approx(0.85)
    assert evidence.metadata["backend"] == "mvs"


def test_result_to_evidence_relative_path(tmp_path):
    """Absolute file_path should be made relative to project_root with forward slashes."""
    client = MvsClient(tmp_path)
    abs_file = tmp_path / "src" / "app.py"
    fake = _make_fake_search_result(file_path=str(abs_file))
    evidence = client._result_to_evidence(fake)
    assert evidence.file_path == "src/app.py"


# ---------------------------------------------------------------------------
# MvsClient.search_code — engine init failure
# ---------------------------------------------------------------------------


def test_search_code_returns_empty_when_engine_unavailable(tmp_path):
    client = MvsClient(tmp_path)
    client._engine_init_attempted = True
    client._engine = None
    result = asyncio.run(client.search_code("sql injection"))
    assert result == []


# ---------------------------------------------------------------------------
# MvsClient.search_similar — no engine
# ---------------------------------------------------------------------------


def test_search_similar_returns_empty_on_engine_failure(tmp_path):
    client = MvsClient(tmp_path)
    client._engine_init_attempted = True
    client._engine = None
    result = asyncio.run(client.search_similar("views.py", function_name="index"))
    assert result == []


def test_search_similar_skips_file_only_seed(tmp_path):
    client = MvsClient(tmp_path)
    client._engine = AsyncMock()
    client._engine_init_attempted = True

    result = asyncio.run(client.search_similar("src/njs_vmcode.c"))

    assert result == []
    client._engine.search_similar.assert_not_called()


# ---------------------------------------------------------------------------
# MvsClient.kg_query — no KG available
# ---------------------------------------------------------------------------


def test_kg_query_returns_error_dict_when_kg_unavailable(tmp_path):
    client = MvsClient(tmp_path)
    client._kg_init_attempted = True
    client._kg = None
    result = asyncio.run(client.kg_query("my_function", relationship="calls"))
    assert "error" in result
    assert result["results"] == []


# ---------------------------------------------------------------------------
# MvsClient.kg_query — mocked KG
# ---------------------------------------------------------------------------


def test_kg_query_calls_relationship(tmp_path):
    client = MvsClient(tmp_path)
    mock_kg = AsyncMock()
    mock_kg.get_call_graph = AsyncMock(
        return_value=[
            {"id": "fn:bar", "name": "bar", "direction": "calls"},
            {"id": "fn:baz", "name": "baz", "direction": "called_by"},
        ]
    )
    client._kg = mock_kg
    client._kg_init_attempted = True

    result = asyncio.run(client.kg_query("foo", relationship="calls", limit=10))
    assert result["entity"] == "foo"
    assert result["relationship"] == "calls"
    assert all(r["direction"] == "calls" for r in result["results"])


# ---------------------------------------------------------------------------
# MvsClient.trace_execution_flow — KG unavailable
# ---------------------------------------------------------------------------


def test_trace_execution_flow_unavailable_kg(tmp_path):
    client = MvsClient(tmp_path)
    client._kg_init_attempted = True
    client._kg = None
    result = asyncio.run(client.trace_execution_flow("entry_fn"))
    assert result["entry"] is None
    assert "error" in result


# ---------------------------------------------------------------------------
# MvsClient.trace_execution_flow — mocked KG
# ---------------------------------------------------------------------------


def test_trace_execution_flow_with_kg(tmp_path):
    client = MvsClient(tmp_path)
    expected = {"entry": {"name": "entry_fn"}, "nodes": [], "edges": [], "paths": [], "total_nodes": 0, "depth_reached": 0, "truncated": False}
    mock_kg = AsyncMock()
    mock_kg.trace_execution_flow = AsyncMock(return_value=expected)
    client._kg = mock_kg
    client._kg_init_attempted = True

    result = asyncio.run(client.trace_execution_flow("entry_fn", depth=2, direction="outgoing"))
    assert result["entry"]["name"] == "entry_fn"
    mock_kg.trace_execution_flow.assert_called_once_with(
        entry_point="entry_fn", depth=2, direction="outgoing"
    )


# ---------------------------------------------------------------------------
# RetrievalBackend MVS methods
# ---------------------------------------------------------------------------


def test_retrieval_backend_search_similar_delegates(tmp_path):
    backend = RetrievalBackend(retrieval_limit=5)
    fake_evidence = SecurityEvidence(
        source="mvs", kind="chunk", summary="similar code", file_path="other.py", score=0.7
    )
    mock_client = AsyncMock()
    mock_client.search_similar = AsyncMock(return_value=[fake_evidence])
    mock_client.project_root = tmp_path

    with patch.object(backend, "_get_mvs_client", return_value=mock_client):
        results = asyncio.run(backend.search_similar("app.py", tmp_path, limit=5))

    assert len(results) == 1
    assert results[0].source == "mvs"


def test_container_mvs_search_similar_script_emits_debug_context(tmp_path):
    env = _DummyDockerEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    script = client._search_similar_script(file_path="src/app.py", function_name="run", limit=8)

    assert "resolved_path = project_root / file_path" in script
    assert '"requested_file_path": file_path' in script
    assert '"resolved_path": str(resolved_path)' in script
    assert '"file_exists": resolved_path.exists()' in script
    assert "import traceback" in script
    assert '"traceback": traceback.format_exc()' in script
    assert "raise SystemExit(1)" in script


def test_container_mvs_search_similar_script_avoids_double_prefixing_errors(tmp_path):
    env = _DummyDockerEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    script = client._search_similar_script(file_path="src/app.py", function_name="run", limit=8)

    assert 'error = str(exc)' in script
    assert 'if not error.startswith("Similar search failed:"):' in script
    assert 'error = f"Similar search failed: {error}"' in script
    assert '"error": error' in script


def test_container_mvs_search_similar_skips_file_only_seed(tmp_path):
    env = _DummyDockerEnv()
    client = DockerExecMvsClient(tmp_path, execution_env=env)

    result = asyncio.run(client.search_similar("src/njs_vmcode.c"))

    assert result == []
    assert env.commands == []


def test_retrieval_backend_uses_docker_exec_client(tmp_path):
    env = _DummyDockerEnv()
    backend = RetrievalBackend(mvs_mode="docker_exec", execution_env=env)
    client = backend._get_mvs_client(tmp_path)
    assert isinstance(client, DockerExecMvsClient)


def test_retrieval_backend_kg_query_delegates(tmp_path):
    backend = RetrievalBackend()
    mock_client = AsyncMock()
    mock_client.kg_query = AsyncMock(
        return_value={"entity": "foo", "relationship": "calls", "results": [{"name": "bar"}]}
    )
    mock_client.project_root = tmp_path

    with patch.object(backend, "_get_mvs_client", return_value=mock_client):
        result = asyncio.run(backend.kg_query("foo", tmp_path, relationship="calls"))

    assert result["entity"] == "foo"
    mock_client.kg_query.assert_called_once_with("foo", relationship="calls", limit=20)


def test_retrieval_backend_search_hybrid_delegates(tmp_path):
    backend = RetrievalBackend(retrieval_limit=4)
    fake_evidence = SecurityEvidence(
        source="mvs", kind="chunk", summary="hybrid result", file_path="view.py", score=0.9
    )
    mock_client = AsyncMock()
    mock_client.search_hybrid = AsyncMock(return_value=[fake_evidence])
    mock_client.project_root = tmp_path

    with patch.object(backend, "_get_mvs_client", return_value=mock_client):
        results = asyncio.run(backend.search_hybrid("XSS injection", tmp_path))

    assert len(results) == 1
    assert results[0].score == pytest.approx(0.9)


def test_retrieval_backend_ensure_project_indexed_delegates(tmp_path):
    backend = RetrievalBackend()
    mock_client = AsyncMock()
    mock_client.ensure_indexed = AsyncMock(return_value=True)
    mock_client.project_root = tmp_path

    with patch.object(backend, "_get_mvs_client", return_value=mock_client):
        result = asyncio.run(backend.ensure_project_indexed(tmp_path))

    assert result is True
    mock_client.ensure_indexed.assert_called_once_with(tmp_path, force=False)


# ---------------------------------------------------------------------------
# Retrieval tools — search_hybrid falls back to semantic_search
# ---------------------------------------------------------------------------


def test_retrieval_tools_search_hybrid_fallback(tmp_path):
    """search_hybrid tool falls back to run_retrieval_query when MVS returns nothing."""
    from minisweagent.security.agent_tools.retrieval_tools import make_retrieval_tools
    from minisweagent.security.models import TaskIntent

    backend = RetrievalBackend()
    gathered_hits = []

    fake_evidence = SecurityEvidence(
        source="heuristic", kind="chunk", summary="hit", file_path="app.py", score=1.0
    )

    async def fake_search_hybrid(query, project_root, **kw):
        return []

    async def fake_retrieval_query(query, project_root, **kw):
        return [fake_evidence]

    backend.search_hybrid = fake_search_hybrid
    backend.run_retrieval_query = fake_retrieval_query

    intent = TaskIntent(vulnerability_family="sqli")
    tools = make_retrieval_tools(
        backend=backend,
        project_root=tmp_path,
        task="find sql injection",
        intent=intent,
        followup_constraints=[],
        previous_alerts=[],
        gathered_alerts=[],
        gathered_hits=gathered_hits,
    )

    tool_map = {s["function"]["name"]: fn for s, fn in tools}
    result = asyncio.run(tool_map["search_hybrid"](query="sql injection"))
    data = json.loads(result)
    assert data["found"] == 1
    assert gathered_hits[0].source == "heuristic"


def test_retrieval_tools_search_hybrid_uses_mvs_when_available(tmp_path):
    """search_hybrid tool returns MVS results when backend returns them."""
    from minisweagent.security.agent_tools.retrieval_tools import make_retrieval_tools
    from minisweagent.security.models import TaskIntent

    backend = RetrievalBackend()
    gathered_hits = []

    mvs_evidence = SecurityEvidence(
        source="mvs", kind="chunk", summary="mvs hit", file_path="view.py", score=0.9
    )

    async def fake_search_hybrid(query, project_root, **kw):
        return [mvs_evidence]

    backend.search_hybrid = fake_search_hybrid

    intent = TaskIntent(vulnerability_family="sqli")
    tools = make_retrieval_tools(
        backend=backend,
        project_root=tmp_path,
        task="find sql injection",
        intent=intent,
        followup_constraints=[],
        previous_alerts=[],
        gathered_alerts=[],
        gathered_hits=gathered_hits,
    )

    tool_map = {s["function"]["name"]: fn for s, fn in tools}
    result = asyncio.run(tool_map["search_hybrid"](query="sql injection"))
    data = json.loads(result)
    assert data["found"] == 1
    assert gathered_hits[0].source == "mvs"


# ---------------------------------------------------------------------------
# Trace tools — kg_query and trace_execution_flow
# ---------------------------------------------------------------------------


def test_trace_tools_kg_query_with_backend(tmp_path):
    from minisweagent.security.agent_tools.trace_tools import make_trace_tools
    from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
    from minisweagent.security.models import CandidateLocation, TaskIntent, TraceRequest

    heuristic_backend = HeuristicTraceBackend()
    retrieval_backend = RetrievalBackend()

    async def fake_kg_query(entity, project_root, *, relationship=None, limit=20):
        return {"entity": entity, "relationship": relationship, "results": [{"name": "bar"}]}

    retrieval_backend.kg_query = fake_kg_query

    candidate = CandidateLocation(file_path="app.py", confidence=0.8)
    request = TraceRequest(
        candidate_id="cand:1",
        candidate=candidate,
        intent=TaskIntent(vulnerability_family="sqli"),
        task="trace",
        project_root=str(tmp_path),
    )
    gathered_nodes = []

    tools = make_trace_tools(
        backend=heuristic_backend,
        retrieval_backend=retrieval_backend,
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=gathered_nodes,
    )

    tool_map = {s["function"]["name"]: fn for s, fn in tools}
    result = asyncio.run(tool_map["kg_query"](entity="my_function", relationship="calls"))
    data = json.loads(result)
    assert data["entity"] == "my_function"
    assert len(data["results"]) == 1


def test_trace_tools_trace_execution_flow_with_backend(tmp_path):
    from minisweagent.security.agent_tools.trace_tools import make_trace_tools
    from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
    from minisweagent.security.models import CandidateLocation, TaskIntent, TraceRequest

    heuristic_backend = HeuristicTraceBackend()
    retrieval_backend = RetrievalBackend()

    mock_client = AsyncMock()
    mock_client.trace_execution_flow = AsyncMock(
        return_value={
            "entry": {"name": "handle_request"},
            "nodes": [{"name": "validate_input"}],
            "edges": [],
            "paths": [],
            "total_nodes": 1,
            "depth_reached": 1,
            "truncated": False,
        }
    )

    candidate = CandidateLocation(file_path="app.py", confidence=0.8)
    request = TraceRequest(
        candidate_id="cand:1",
        candidate=candidate,
        intent=TaskIntent(vulnerability_family="sqli"),
        task="trace",
        project_root=str(tmp_path),
    )
    gathered_nodes = []

    with patch.object(retrieval_backend, "_get_mvs_client", return_value=mock_client):
        tools = make_trace_tools(
            backend=heuristic_backend,
            retrieval_backend=retrieval_backend,
            joern_client=None,
            request=request,
            project_root=tmp_path,
            gathered_nodes=gathered_nodes,
        )
        tool_map = {s["function"]["name"]: fn for s, fn in tools}
        result = asyncio.run(tool_map["trace_execution_flow"](entry_point="handle_request", depth=3, direction="outgoing"))

    data = json.loads(result)
    assert data["nodes_count"] == 1
    assert data["entry"]["name"] == "handle_request"


def test_trace_tools_tree_sitter_helpers(tmp_path):
    from minisweagent.security.agent_tools.trace_tools import make_trace_tools
    from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
    from minisweagent.security.models import CandidateLocation, TaskIntent, TraceRequest

    app_file = tmp_path / "app.py"
    app_file.write_text(
        "\n".join(
            [
                "def helper(value):",
                "    return value",
                "",
                "def render_profile(request, cursor):",
                "    username = request.args['name']",
                "    if username:",
                "        return cursor.execute(username)",
            ]
        ),
        encoding="utf-8",
    )

    heuristic_backend = HeuristicTraceBackend()
    request = TraceRequest(
        candidate_id="cand:1",
        candidate=CandidateLocation(file_path="app.py", symbol="render_profile", line_start=5, line_end=7),
        intent=TaskIntent(vulnerability_family="sqli"),
        task="trace",
        project_root=str(tmp_path),
    )

    tools = make_trace_tools(
        backend=heuristic_backend,
        retrieval_backend=None,
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    tool_map = {s["function"]["name"]: fn for s, fn in tools}

    definition = json.loads(asyncio.run(tool_map["find_definition"](symbol="render_profile")))
    enclosing = json.loads(asyncio.run(tool_map["read_enclosing_symbol"](file_path="app.py", line_start=5, line_end=6)))
    guards = json.loads(
        asyncio.run(
            tool_map["trace_condition_guards"](file_path="app.py", symbol="username", line_start=5, line_end=7)
        )
    )

    assert definition["found"] is True
    assert "render_profile" in definition["result"]["code"]
    assert enclosing["node_type"] == "function_definition"
    assert guards["found"] >= 1


def test_trace_tools_semantic_search_not_available_without_backend(tmp_path):
    from minisweagent.security.agent_tools.trace_tools import make_trace_tools
    from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
    from minisweagent.security.models import CandidateLocation, TaskIntent, TraceRequest

    heuristic_backend = HeuristicTraceBackend()

    candidate = CandidateLocation(file_path="app.py", confidence=0.8)
    request = TraceRequest(
        candidate_id="cand:1",
        candidate=candidate,
        intent=TaskIntent(vulnerability_family="sqli"),
        task="trace",
        project_root=str(tmp_path),
    )

    tools = make_trace_tools(
        backend=heuristic_backend,
        retrieval_backend=None,
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )

    tool_map = {s["function"]["name"]: fn for s, fn in tools}
    result = asyncio.run(tool_map["semantic_search"](query="user input"))
    data = json.loads(result)
    assert "not available" in data["message"].lower()
