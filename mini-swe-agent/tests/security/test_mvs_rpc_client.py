"""End-to-end tests for the MVS NDJSON/TCP client and the SEC-bench
runner-side sidecar lifecycle helpers.

The tests do not require Docker.  Instead they spin up a small in-process
``asyncio`` TCP server that mimics the public method surface of
``mcp-vector-search/docker/mvs_server.py`` and drive ``MvsRpcClient`` against
it.  This keeps the protocol contract (message envelope, encoding, framing)
covered without depending on the full MVS stack.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import socket
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from minisweagent.security.backends.mvs_client import create_mvs_client
from minisweagent.security.backends.mvs_rpc_client import MvsRpcClient

# ---------------------------------------------------------------------------
# Fake NDJSON/TCP server
# ---------------------------------------------------------------------------


class _FakeMvsServer:
    """Minimal NDJSON/TCP server that mirrors mvs-srv method dispatch."""

    def __init__(self, *, scripted_responses: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.received: list[dict[str, Any]] = []
        self.scripted_responses = {key: list(value) for key, value in (scripted_responses or {}).items()}
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def __aenter__(self) -> _FakeMvsServer:
        self._server = await asyncio.start_server(self._on_connection, host="127.0.0.1", port=0)
        sockets = self._server.sockets or []
        assert sockets, "fake mvs server did not bind a socket"
        self.port = int(sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._server is None:
            return
        self._server.close()
        await self._server.wait_closed()

    async def _on_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                line = await reader.readline()
                if not line:
                    return
                request = json.loads(line.decode("utf-8"))
                self.received.append(request)
                response = self._build_response(request)
                writer.write((json.dumps(response) + "\n").encode("utf-8"))
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            return
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _build_response(self, request: dict[str, Any]) -> dict[str, Any]:
        method = str(request.get("method", ""))
        if self.scripted_responses.get(method):
            scripted = self.scripted_responses[method].pop(0)
            return {**scripted, "id": request.get("id", "")}
        if method == "bootstrap":
            return {
                "id": request.get("id", ""),
                "ok": True,
                "result": {"status": "ready", "engine_loaded": True, "kg_loaded": True},
            }
        if method == "search_code":
            return {
                "id": request.get("id", ""),
                "ok": True,
                "result": {
                    "status": "ready",
                    "results": [
                        {
                            "content": "void run() { /* … */ }",
                            "file_path": "/src/njs/src/run.c",
                            "start_line": 10,
                            "end_line": 20,
                            "similarity_score": 0.71,
                            "function_name": "run",
                            "class_name": None,
                            "language": "c",
                            "chunk_type": "function",
                        }
                    ],
                },
            }
        if method == "search_similar":
            return {
                "id": request.get("id", ""),
                "ok": True,
                "result": {
                    "results": [],
                    "requested_file_path": request.get("params", {}).get("file_path", ""),
                    "resolved_path": "/src/njs/some.c",
                    "file_exists": True,
                    "function_name": request.get("params", {}).get("function_name"),
                    "limit": int(request.get("params", {}).get("limit", 0) or 0),
                },
            }
        if method == "ensure_indexed":
            return {
                "id": request.get("id", ""),
                "ok": True,
                "result": {"status": "success", "files_processed": 12, "chunks_indexed": 88},
            }
        if method == "kg_query":
            params = request.get("params", {}) or {}
            return {
                "id": request.get("id", ""),
                "ok": True,
                "result": {
                    "entity": params.get("entity"),
                    "relationship": params.get("relationship"),
                    "results": [],
                },
            }
        if method == "trace_execution_flow":
            return {
                "id": request.get("id", ""),
                "ok": True,
                "result": {
                    "entry": {"name": request.get("params", {}).get("entry_point")},
                    "nodes": [],
                    "edges": [],
                    "paths": [],
                    "total_nodes": 0,
                    "depth_reached": 0,
                    "truncated": False,
                },
            }
        return {"id": request.get("id", ""), "ok": False, "error": "unknown method", "error_kind": "unknown_method"}


# ---------------------------------------------------------------------------
# create_mvs_client routing
# ---------------------------------------------------------------------------


def test_create_mvs_client_returns_rpc_client_when_host_and_port_set(tmp_path: Path) -> None:
    client = create_mvs_client(
        tmp_path,
        mvs_mode="rpc_server",
        mvs_server_host="127.0.0.1",
        mvs_server_port=7341,
        mvs_server_connect_timeout=15.0,
        bootstrap_timeout=120,
        search_timeout=45,
    )
    assert isinstance(client, MvsRpcClient)
    assert client.host == "127.0.0.1"
    assert client.port == 7341
    assert client.connect_timeout == pytest.approx(15.0)
    assert client.request_timeout == pytest.approx(45.0)
    assert client.bootstrap_timeout == pytest.approx(120.0)


def test_create_mvs_client_falls_back_to_host_client_when_rpc_endpoint_missing(tmp_path: Path) -> None:
    client = create_mvs_client(
        tmp_path,
        mvs_mode="rpc_server",
        mvs_server_host="",
        mvs_server_port=0,
    )
    assert not isinstance(client, MvsRpcClient)


# ---------------------------------------------------------------------------
# End-to-end happy path
# ---------------------------------------------------------------------------


def _run_async(coro: Any) -> Any:
    return asyncio.run(coro)


async def _exercise_full_flow(tmp_path: Path) -> dict[str, Any]:
    async with _FakeMvsServer() as server:
        client = MvsRpcClient(
            tmp_path,
            host="127.0.0.1",
            port=server.port,
            connect_timeout=5.0,
            request_timeout=5.0,
            bootstrap_timeout=5.0,
            container_project_root="/src/njs",
        )
        try:
            ensured = await client.ensure_indexed(force=False)
            evidence = await client.search_code("strncpy buffer overflow", limit=3, search_mode="hybrid")
            similar = await client.search_similar("src/run.c", function_name="run", limit=4)
            kg_result = await client.kg_query("run", relationship="calls", limit=10)
            trace_result = await client.trace_execution_flow("run", depth=2, direction="outgoing")
        finally:
            await client.close()
        return {
            "ensured": ensured,
            "evidence": evidence,
            "similar": similar,
            "kg": kg_result,
            "trace": trace_result,
            "received": list(server.received),
        }


def test_rpc_client_round_trips_through_fake_server(tmp_path: Path) -> None:
    outcome = _run_async(_exercise_full_flow(tmp_path))

    received = outcome["received"]
    methods = [item.get("method") for item in received]
    # Indexing must not bootstrap the search engine first: on a fresh checkout
    # the vector store may not exist until ensure_indexed creates it.
    assert methods[0] == "ensure_indexed"
    assert methods[1] == "bootstrap"
    assert methods.count("bootstrap") == 1
    assert "ensure_indexed" in methods
    assert "search_code" in methods
    assert "search_similar" in methods
    assert "kg_query" in methods
    assert "trace_execution_flow" in methods

    for request in received:
        assert "id" in request and isinstance(request["id"], str) and request["id"]
        assert isinstance(request.get("params"), dict)
    search_code_request = next(item for item in received if item.get("method") == "search_code")
    search_similar_request = next(item for item in received if item.get("method") == "search_similar")
    assert search_code_request["params"]["timeout"] == pytest.approx(5.0)
    assert search_similar_request["params"]["timeout"] == pytest.approx(5.0)

    assert outcome["ensured"]["ok"] is True
    assert outcome["ensured"]["files_processed"] == 12

    evidence = outcome["evidence"]
    assert len(evidence) == 1
    item = evidence[0]
    # MvsRpcClient should rewrite absolute container paths into project-root
    # relative POSIX paths via PurePosixPath(...).relative_to(container root).
    assert str(item.file_path).replace("\\", "/") == "src/run.c"
    # _result_to_evidence projects function_name into the SecurityEvidence.symbol.
    assert item.symbol == "run"
    assert item.metadata.get("backend") == "mvs"

    similar = outcome["similar"]
    assert similar == []

    assert outcome["kg"]["entity"] == "run"
    assert outcome["kg"]["relationship"] == "calls"
    assert outcome["trace"]["depth_reached"] == 0


def test_rpc_client_retries_bootstrap_after_indexing_creates_vector_store(tmp_path: Path) -> None:
    async def _run() -> tuple[list[Any], list[Any], list[dict[str, Any]]]:
        async with _FakeMvsServer(
            scripted_responses={
                "bootstrap": [
                    {
                        "ok": True,
                        "result": {
                            "status": "engine_unavailable",
                            "engine_loaded": False,
                            "kg_loaded": False,
                        },
                    },
                    {
                        "ok": True,
                        "result": {
                            "status": "ready",
                            "engine_loaded": True,
                            "kg_loaded": True,
                        },
                    },
                ]
            }
        ) as server:
            client = MvsRpcClient(
                tmp_path,
                host="127.0.0.1",
                port=server.port,
                connect_timeout=2.0,
                request_timeout=2.0,
                bootstrap_timeout=2.0,
                container_project_root="/src/njs",
            )
            try:
                before_index = await client.search_code("before index", limit=2)
                ensured = await client.ensure_indexed(force=False)
                after_index = await client.search_code("after index", limit=2)
            finally:
                await client.close()
        assert ensured["ok"] is True
        return before_index, after_index, list(server.received)

    before_index, after_index, received = _run_async(_run())
    assert before_index == []
    assert len(after_index) == 1
    assert [item.get("method") for item in received] == [
        "bootstrap",
        "ensure_indexed",
        "bootstrap",
        "search_code",
    ]


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


def test_rpc_client_returns_unavailable_when_bootstrap_fails(tmp_path: Path) -> None:
    async def _run() -> list[Any]:
        async with _FakeMvsServer(
            scripted_responses={
                "bootstrap": [{"ok": False, "error": "engine init crashed", "error_kind": "engine_unavailable"}]
            }
        ) as server:
            client = MvsRpcClient(tmp_path, host="127.0.0.1", port=server.port)
            try:
                return await client.search_code("anything", limit=4)
            finally:
                await client.close()

    results = _run_async(_run())
    assert results == []


def test_rpc_client_logs_engine_error_and_index_dir_on_bootstrap_failure(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Regression: when the sidecar reports an init error, surface it on the host.

    The previous behaviour swallowed the ``engine_error`` field returned by
    ``handle_bootstrap`` and only logged a generic ``engine_unavailable`` status.
    That made the ``MVS_INDEX_DIR`` regression in the sidecar invisible from
    the host and forced us to ``docker logs`` the sidecar to debug.
    """

    async def _run() -> list[Any]:
        async with _FakeMvsServer(
            scripted_responses={
                "bootstrap": [
                    {
                        "ok": True,
                        "result": {
                            "status": "engine_unavailable",
                            "engine_loaded": False,
                            "kg_loaded": False,
                            "engine_error": "ProjectNotFoundError: Project not initialized at /src/njs",
                            "kg_error": "FileNotFoundError: knowledge_graph",
                            "index_dir": "/var/cache/mvs-index",
                            "external_index": True,
                        },
                    }
                ]
            }
        ) as server:
            client = MvsRpcClient(tmp_path, host="127.0.0.1", port=server.port)
            try:
                return await client.search_code("anything", limit=4)
            finally:
                await client.close()

    with caplog.at_level("WARNING", logger="security.mvs_rpc_client"):
        results = _run_async(_run())

    assert results == []
    bootstrap_messages = [record.getMessage() for record in caplog.records if "bootstrap failed" in record.getMessage()]
    assert bootstrap_messages, "bootstrap failure must be logged"
    message = bootstrap_messages[0]
    assert "ProjectNotFoundError" in message
    assert "Project not initialized at /src/njs" in message
    assert "kg_error=FileNotFoundError" in message
    assert "index_dir=/var/cache/mvs-index" in message
    assert "external_index=True" in message


def test_rpc_client_handles_unreachable_server(tmp_path: Path) -> None:
    # Bind & immediately close a socket to grab an unused port that no one is
    # listening on for the duration of the test.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        unused_port = int(probe.getsockname()[1])

    async def _run() -> list[Any]:
        client = MvsRpcClient(
            tmp_path,
            host="127.0.0.1",
            port=unused_port,
            connect_timeout=0.5,
            request_timeout=0.5,
            bootstrap_timeout=0.5,
        )
        try:
            return await client.search_code("anything", limit=4)
        finally:
            await client.close()

    assert _run_async(_run()) == []


def test_rpc_client_recovers_after_server_drops_connection(tmp_path: Path) -> None:
    """A dropped connection must not poison subsequent requests."""

    class _DroppingServer(_FakeMvsServer):
        def __init__(self) -> None:
            super().__init__()
            self._first = True

        async def _on_connection(self, reader, writer) -> None:
            if self._first:
                self._first = False
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return
            await super()._on_connection(reader, writer)

    async def _run() -> list[Any]:
        async with _DroppingServer() as server:
            client = MvsRpcClient(
                tmp_path,
                host="127.0.0.1",
                port=server.port,
                connect_timeout=2.0,
                request_timeout=2.0,
                bootstrap_timeout=2.0,
            )
            try:
                first = await client.search_code("first", limit=2)
                # Reset the bootstrap latch so the next call re-tries the
                # handshake against the now-stable connection.
                client._bootstrap_ok = None  # type: ignore[attr-defined]
                second = await client.search_code("second", limit=2)
                return [first, second]
            finally:
                await client.close()

    first, second = _run_async(_run())
    assert first == []
    assert isinstance(second, list)


# ---------------------------------------------------------------------------
# SEC-bench runner sidecar helpers
# ---------------------------------------------------------------------------


def _load_runner_module() -> Any:
    runner_path = Path(__file__).resolve().parents[3] / "SEC-bench" / "secb" / "runners" / "minisweagent.py"
    spec = importlib.util.spec_from_file_location("secb_runner_minisweagent_rpc", runner_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pick_free_tcp_port_returns_usable_port() -> None:
    module = _load_runner_module()
    port = module._pick_free_tcp_port("127.0.0.1")
    assert isinstance(port, int)
    assert port > 0
    assert port < 65536


def test_mvs_sidecar_settings_sanitises_instance_id() -> None:
    module = _load_runner_module()
    settings = module._mvs_sidecar_settings(
        {
            "mvs_server_image": "minisweagent-mvs-server:py312",
            "mvs_server_port": 7341,
            "mvs_server_host_bind": "127.0.0.1",
            "mvs_server_container_source_path": "/src",
            "mvs_server_container_prefix": "mvs-srv",
            "mvs_server_volume_prefix": "secb-mvs-src",
            "mvs_server_startup_timeout": 200,
            "mvs_server_connect_timeout": 25,
            "mvs_server_log_level": "DEBUG",
            "mvs_server_memory": "4g",
            "mvs_server_cpus": "2",
        },
        instance_id="njs.cve-2022-32414",
    )
    assert settings["image"] == "minisweagent-mvs-server:py312"
    # Dots and dashes are valid in Docker resource names, so the suffix keeps
    # the SEC-bench instance shape intact.  A unique 8-char hex token is
    # appended so successive runs of the same instance never collide on
    # already-existing Docker volumes (see fix for "MVS not normally working").
    container_name = settings["container_name"]
    source_volume = settings["source_volume"]
    assert isinstance(container_name, str)
    assert isinstance(source_volume, str)
    assert re.fullmatch(r"mvs-srv-njs\.cve-2022-32414-[0-9a-f]{8}", container_name), container_name
    assert re.fullmatch(r"secb-mvs-src-njs\.cve-2022-32414-[0-9a-f]{8}", source_volume), source_volume
    assert settings["container_port"] == 7341
    assert settings["host_bind"] == "127.0.0.1"
    assert settings["container_source_path"] == "/src"
    assert settings["startup_timeout"] == pytest.approx(200.0)
    assert settings["connect_timeout"] == pytest.approx(25.0)
    assert settings["memory"] == "4g"
    assert settings["cpus"] == "2"
    assert settings["log_level"] == "DEBUG"


def test_start_mvs_sidecar_builds_expected_docker_invocation() -> None:
    module = _load_runner_module()
    settings = module._mvs_sidecar_settings(
        {
            "mvs_server_image": "minisweagent-mvs-server:py312",
            "mvs_server_port": 7341,
            "mvs_server_host_bind": "127.0.0.1",
            "mvs_server_container_source_path": "/src",
            "mvs_server_container_prefix": "mvs-srv",
            "mvs_server_volume_prefix": "secb-mvs-src",
            "mvs_server_memory": "4g",
            "mvs_server_extra_run_args": ["--ulimit", "nofile=8192:8192"],
            "mvs_server_log_level": "INFO",
        },
        instance_id="mruby.cve-2022-0240",
    )

    with patch.object(module.subprocess, "run") as mock_run:
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "deadbeef\n"
        mock_run.return_value.stderr = ""
        container_id = module._start_mvs_sidecar(
            executable="docker",
            settings=settings,
            project_root="/src/mruby",
            host_port=54321,
        )

    assert container_id == "deadbeef"
    args = mock_run.call_args.args[0]
    assert args[0] == "docker"
    assert args[1] == "run"
    assert "--rm" in args
    assert "-d" in args
    assert "--name" in args
    name_idx = args.index("--name")
    assert re.fullmatch(
        r"mvs-srv-mruby\.cve-2022-0240-[0-9a-f]{8}", args[name_idx + 1]
    ), args[name_idx + 1]
    publish_idx = args.index("-p")
    assert args[publish_idx + 1] == "127.0.0.1:54321:7341"
    volume_args = [args[idx + 1] for idx, value in enumerate(args) if value == "-v"]
    assert any(
        re.fullmatch(r"secb-mvs-src-mruby\.cve-2022-0240-[0-9a-f]{8}:/src", v)
        for v in volume_args
    ), volume_args
    env_args = [args[idx + 1] for idx, value in enumerate(args) if value == "-e"]
    assert "MVS_PROJECT_ROOT=/src/mruby" in env_args
    assert "MVS_SERVER_PORT=7341" in env_args
    assert "MVS_SERVER_LOG_LEVEL=INFO" in env_args
    assert "--memory" in args and args[args.index("--memory") + 1] == "4g"
    assert "--ulimit" in args and args[args.index("--ulimit") + 1] == "nofile=8192:8192"
    assert args[-1] == "minisweagent-mvs-server:py312"


def test_start_mvs_sidecar_raises_on_docker_failure() -> None:
    module = _load_runner_module()
    settings = module._mvs_sidecar_settings({}, instance_id="x.cve")
    with patch.object(module.subprocess, "run") as mock_run:
        mock_run.return_value.returncode = 125
        mock_run.return_value.stdout = ""
        mock_run.return_value.stderr = "Error: image not found"
        with pytest.raises(RuntimeError, match="Failed to start MVS sidecar"):
            module._start_mvs_sidecar(
                executable="docker",
                settings=settings,
                project_root="/src/x",
                host_port=12345,
            )


def test_wait_for_mvs_sidecar_succeeds_when_listener_exists() -> None:
    module = _load_runner_module()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    try:
        port = int(listener.getsockname()[1])
        # Should return immediately because the socket is accepting connections.
        module._wait_for_mvs_sidecar("127.0.0.1", port, timeout=5.0)
    finally:
        listener.close()


def test_wait_for_mvs_sidecar_raises_when_no_listener() -> None:
    module = _load_runner_module()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        unused_port = int(probe.getsockname()[1])
    with pytest.raises(RuntimeError, match="did not become reachable"):
        module._wait_for_mvs_sidecar("127.0.0.1", unused_port, timeout=0.5)


def test_build_agent_config_threads_rpc_server_endpoint_into_agent_and_env(tmp_path: Path) -> None:
    module = _load_runner_module()

    instance = {
        "instance_id": "njs.cve-2022-32414",
        "work_dir": "/src/njs",
        "repo": "njs",
    }
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano", "type": "LiteLLMModel"},
        "task": {"type": "patch", "timeout_seconds": 600},
        "docker": {"image_prefix": "fake.eval", "run_kwargs": {"network_mode": "host"}},
        "minisweagent": {
            "mvs_mode": "rpc_server",
            "mvs_server_host_bind": "127.0.0.1",
            "mvs_server_port": 7341,
            "mvs_server_container_source_path": "/src",
            "mvs_server_volume_prefix": "secb-mvs-src",
            "mvs_server_container_prefix": "mvs-srv",
            "mvs_server_connect_timeout": 25.0,
        },
    }

    rpc_context = {
        **module._mvs_sidecar_settings(config["minisweagent"], instance["instance_id"]),
        "host": "127.0.0.1",
        "port": 51234,
    }

    fake_mswea = {
        "get_config_from_spec": lambda _spec: {},
        "recursive_merge": lambda *parts: {key: value for part in parts for key, value in part.items()},
    }

    merged, _task = module._build_agent_config(
        fake_mswea, config, instance, tmp_path, "patch", rpc_context=rpc_context
    )

    agent_cfg = merged["agent"]
    assert agent_cfg["mvs_mode"] == "rpc_server"
    assert agent_cfg["mvs_server_host"] == "127.0.0.1"
    assert agent_cfg["mvs_server_port"] == 51234
    assert agent_cfg["mvs_server_connect_timeout"] == pytest.approx(25.0)
    # Joern must NOT inherit "rpc_server" — that is MVS-only.
    assert agent_cfg["joern_mode"] == ""

    env_cfg = merged["environment"]
    run_args = env_cfg["run_args"]
    expected_volume_arg = f"{rpc_context['source_volume']}:/src"
    assert "-v" in run_args
    volume_index = run_args.index("-v")
    assert run_args[volume_index + 1] == expected_volume_arg
