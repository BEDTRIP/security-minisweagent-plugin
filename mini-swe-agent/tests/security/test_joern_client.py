import asyncio
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from minisweagent.security.agent_tools.trace_tools import make_trace_tools
from minisweagent.security.backends.container_joern_client import (
    DockerExecJoernClient,
    _select_joern_error_lines,
)
from minisweagent.security.backends.joern_client import JoernClient, _joern_query_template, create_joern_client
from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
from minisweagent.security.indexing import IndexCoordinator
from minisweagent.security.models import CandidateLocation, TaskIntent, TraceRequest


def test_create_joern_client_host_mode(tmp_path):
    client = create_joern_client(tmp_path)
    assert isinstance(client, JoernClient)


def test_create_joern_client_container_mode_preserves_requested_language(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": str(tmp_path)})(), "execute_internal": lambda *args, **kwargs: None})()
    client = create_joern_client(tmp_path, joern_mode="docker_exec", execution_env=env, joern_language="c")

    assert isinstance(client, DockerExecJoernClient)
    assert client.joern_language == "c"


def test_index_coordinator_runs_joern_when_enabled(tmp_path):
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
            },
        ) as try_joern:
            status = coordinator.ensure_index(tmp_path, force=True)

    assert status.backend == "joern"
    assert status.metadata["joern_active"] is True
    assert status.metadata["joern_cpg_path"] == "/tmp/cpg.bin"
    assert status.metadata["joern_file_count"] == 12
    assert status.metadata["joern_method_count"] == 34
    assert status.metadata["joern_call_count"] == 56
    assert status.metadata["joern_language"] == "NEWC"
    assert status.metadata["joern_requested_language"] == "c"
    try_joern.assert_called_once_with(tmp_path, force=True)


def test_index_coordinator_marks_joern_inactive_when_cpg_not_queryable(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('hi')\n", encoding="utf-8")

    coordinator = IndexCoordinator(joern_enabled=True)
    with patch.object(coordinator, "_try_mvs_index", return_value={"ok": False, "error": "mvs_unavailable"}):
        with patch.object(
            coordinator,
            "_try_joern_index",
            return_value={
                "ok": False,
                "status": "degraded",
                "health_ok": False,
                "health_phase": "cpg_load",
                "error": "joern indexed CPG is not queryable",
                "stats_ok": False,
                "stats_error": "Applying default overlays",
                "cpg_path": "/tmp/cpg.bin",
                "cache_key": "abc",
            },
        ):
            status = coordinator.ensure_index(tmp_path, force=True)

    assert status.backend == "metadata_snapshot"
    assert status.metadata["joern_active"] is False
    assert status.metadata["joern_health_ok"] is False
    assert status.metadata["joern_health_phase"] == "cpg_load"
    assert status.metadata["joern_stats_ok"] is False
    assert "Applying default overlays" in status.metadata["joern_stats_error"]


def test_index_coordinator_marks_structural_only_joern_active(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('hi')\n", encoding="utf-8")

    coordinator = IndexCoordinator(joern_enabled=True)
    with patch.object(coordinator, "_try_mvs_index", return_value={"ok": False, "error": "mvs_unavailable"}):
        with patch.object(
            coordinator,
            "_try_joern_index",
            return_value={
                "ok": True,
                "status": "degraded",
                "health_ok": True,
                "health_phase": "queryable",
                "error": "joern default overlays failed; continuing with structural-only queries",
                "error_kind": "overlay_failure",
                "file_count": 12,
                "method_count": 34,
                "call_count": 56,
                "joern_structural_ok": True,
                "joern_dataflow_ok": False,
                "joern_load_mode": "structural_only",
            },
        ):
            status = coordinator.ensure_index(tmp_path, force=True)

    assert status.backend == "joern"
    assert status.metadata["joern_active"] is True
    assert status.metadata["joern_structural_ok"] is True
    assert status.metadata["joern_dataflow_ok"] is False
    assert status.metadata["joern_load_mode"] == "structural_only"


def test_trace_tools_joern_queries_with_backend(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "\n".join(
            [
                "def render_profile(request, cursor):",
                "    username = request.args['name']",
                "    if username:",
                "        return cursor.execute(username)",
            ]
        ),
        encoding="utf-8",
    )
    candidate = CandidateLocation(file_path="app.py", symbol="render_profile", line_start=2, line_end=4, confidence=0.9)
    request = TraceRequest(
        candidate_id="cand:1",
        candidate=candidate,
        intent=TaskIntent(vulnerability_family="sqli"),
        task="trace",
        project_root=str(tmp_path),
        trace_scope="inter_procedural",
    )
    joern_client = AsyncMock()
    joern_client.dataflow_slice = AsyncMock(return_value={"backend": "joern", "found": True, "results": [{"code": "username"}]})
    joern_client.trace_taint_flow = AsyncMock(return_value={"backend": "joern", "found": True, "paths": [{"source": "username", "sink": "execute"}]})
    joern_client.find_reachable_sinks = AsyncMock(return_value={"backend": "joern", "found": True, "results": [{"code": "execute"}]})
    joern_client.find_control_dependencies = AsyncMock(return_value={"backend": "joern", "found": True, "results": [{"code": "if username:"}]})
    joern_client.find_error_paths = AsyncMock(return_value={"backend": "joern", "found": True, "results": [{"code": "raise"}]})

    backend = HeuristicTraceBackend(joern_client=joern_client)
    tools = make_trace_tools(
        backend=backend,
        retrieval_backend=None,
        joern_client=joern_client,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    tool_map = {s["function"]["name"]: fn for s, fn in tools}

    assert json.loads(asyncio.run(tool_map["dataflow_slice"](symbol="username")))["backend"] == "joern"
    assert json.loads(asyncio.run(tool_map["trace_taint_flow"](source_symbol="username", sink_symbol="execute")))["found"] is True
    assert json.loads(asyncio.run(tool_map["find_reachable_sinks"](symbol="username")))["found"] is True
    assert json.loads(asyncio.run(tool_map["find_control_dependencies"](file_path="app.py", symbol="username")))["found"] is True
    assert json.loads(asyncio.run(tool_map["find_error_paths"](file_path="app.py", symbol="username")))["found"] is True


def test_trace_tools_block_only_dataflow_queries_in_structural_mode(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("print('hi')\n", encoding="utf-8")
    candidate = CandidateLocation(file_path="app.py", symbol="render_profile", line_start=1, line_end=1, confidence=0.9)
    request = TraceRequest(
        candidate_id="cand:structural",
        candidate=candidate,
        intent=TaskIntent(vulnerability_family="native_cve"),
        task="trace",
        project_root=str(tmp_path),
        trace_scope="inter_procedural",
    )
    joern_client = AsyncMock()
    joern_client._index_status = {"joern_structural_ok": True, "joern_dataflow_ok": False, "joern_load_mode": "structural_only"}
    joern_client.find_control_dependencies = AsyncMock(return_value={"backend": "joern", "found": True, "results": [{"code": "if ok"}]})
    joern_client.find_error_paths = AsyncMock(return_value={"backend": "joern", "found": True, "results": [{"code": "raise"}]})
    joern_client.find_reachable_sinks = AsyncMock(return_value={"backend": "joern", "found": True, "results": [{"code": "sink"}]})

    backend = HeuristicTraceBackend(joern_client=joern_client)
    tools = make_trace_tools(
        backend=backend,
        retrieval_backend=None,
        joern_client=joern_client,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    tool_map = {s["function"]["name"]: fn for s, fn in tools}

    dataflow = json.loads(asyncio.run(tool_map["dataflow_slice"](symbol="user_input")))
    taint = json.loads(asyncio.run(tool_map["trace_taint_flow"](source_symbol="user_input", sink_symbol="sink")))
    control = json.loads(asyncio.run(tool_map["find_control_dependencies"](file_path="app.py", symbol="user_input")))

    assert dataflow["error_kind"] == "dataflow_unavailable"
    assert taint["error_kind"] == "dataflow_unavailable"
    assert control["found"] is True
    joern_client.find_control_dependencies.assert_awaited_once()


def test_trace_tools_hide_joern_queries_when_backend_absent(tmp_path):
    candidate = CandidateLocation(file_path="app.py", confidence=0.8)
    request = TraceRequest(
        candidate_id="cand:1",
        candidate=candidate,
        intent=TaskIntent(vulnerability_family="sqli"),
        task="trace",
        project_root=str(tmp_path),
    )
    tools = make_trace_tools(
        backend=HeuristicTraceBackend(),
        retrieval_backend=None,
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    tool_map = {s["function"]["name"]: fn for s, fn in tools}
    assert "dataflow_slice" not in tool_map


def test_runner_build_environment_config_mounts_joern_runtime(tmp_path):
    runner_path = Path(__file__).resolve().parents[3] / "SEC-bench" / "secb" / "runners" / "minisweagent.py"
    spec = importlib.util.spec_from_file_location("secb_runner_minisweagent", runner_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)

    config = {
        "docker": {"image_prefix": "example", "run_kwargs": {}},
        "task": {"timeout_seconds": 60},
        "minisweagent": {
            "mvs_mode": "docker_exec",
            "joern_enabled": True,
            "joern_mode": "docker_exec",
            "joern_runtime_volume": "joern-runtime",
            "joern_cache_volume": "joern-cache",
            "joern_container_runtime_path": "/opt/joern",
            "joern_container_cache_path": "/opt/joern-cache",
        },
    }
    instance = {"instance_id": "demo", "work_dir": "/src/demo"}

    env_cfg = module._build_environment_config(instance, config, "patch")

    assert "-v" in env_cfg["run_args"]
    assert "joern-runtime:/opt/joern" in env_cfg["run_args"]
    assert "joern-cache:/opt/joern-cache" in env_cfg["run_args"]


def test_runner_ensure_joern_runtime_volume_prepares_runtime():
    runner_path = Path(__file__).resolve().parents[3] / "SEC-bench" / "secb" / "runners" / "minisweagent.py"
    spec = importlib.util.spec_from_file_location("secb_runner_minisweagent", runner_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)

    config = {
        "docker": {"executable": "docker"},
        "minisweagent": {
            "joern_enabled": True,
            "joern_mode": "docker_exec",
            "joern_runtime_image": "ghcr.io/joernio/joern:latest",
            "joern_runtime_volume": "joern-runtime",
            "joern_cache_volume": "joern-cache",
            "joern_runtime_image_path": "/opt/joern-runtime",
        },
    }

    with patch.object(module, "_docker_volume_exists", side_effect=[False, False]):
        with patch.object(module, "_ensure_docker_volume") as ensure_volume:
            with patch.object(module.subprocess, "run") as mock_run:
                mock_run.return_value.returncode = 0
                mock_run.return_value.stdout = "runtime-populated"
                mock_run.return_value.stderr = ""
                module._ensure_joern_runtime_volume(config)

    assert ensure_volume.call_count == 2
    sync_command = mock_run.call_args.args[0][-1]
    assert "src='/opt/joern-runtime'" in sync_command
    assert "java-home/bin/java" in sync_command
    assert "java-home/lib/tzdb.dat" in sync_command
    assert "java-home/conf/security/java.security" in sync_command
    assert ".joern-runtime-layout-v2" in sync_command
    assert "joern runtime image is stale or incomplete" in sync_command


def test_runner_ensure_joern_runtime_volume_fails_for_stale_image_layout():
    runner_path = Path(__file__).resolve().parents[3] / "SEC-bench" / "secb" / "runners" / "minisweagent.py"
    spec = importlib.util.spec_from_file_location("secb_runner_minisweagent", runner_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)

    config = {
        "docker": {"executable": "docker"},
        "minisweagent": {
            "joern_enabled": True,
            "joern_mode": "docker_exec",
            "joern_runtime_image": "ghcr.io/joernio/joern:latest",
            "joern_runtime_volume": "joern-runtime",
            "joern_runtime_image_path": "/opt/joern-runtime",
        },
    }

    with patch.object(module, "_docker_volume_exists", return_value=True):
        with patch.object(module.subprocess, "run") as mock_run:
            mock_run.return_value.returncode = 1
            mock_run.return_value.stdout = ""
            mock_run.return_value.stderr = "joern runtime image is stale or incomplete; rebuild the Joern runtime image"
            with pytest.raises(RuntimeError, match="rebuild the Joern runtime image"):
                module._ensure_joern_runtime_volume(config)


def test_docker_exec_joern_client_bootstrap_requires_java_runtime(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": str(tmp_path)})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    bootstrap = client._bootstrap_script()
    assert 'runtime_path / "java-home" / "bin" / "java"' in bootstrap
    assert 'runtime_path / "joern-home" / "bin" / name' in bootstrap
    assert '"java_bin": java_bin' in bootstrap
    assert "joern runtime layout is stale; rebuild the Joern runtime image" in bootstrap
    assert 'runtime_path / "java-home" / "lib" / "tzdb.dat"' in bootstrap
    assert 'runtime_path / "java-home" / "conf" / "security" / "java.security"' in bootstrap
    assert "joern runtime java-home is incomplete; refresh the Joern runtime volume" in bootstrap
    index_script = client._ensure_index_script(force=False)
    assert 'println("__MSWEA_JOERN_JSON_START__")' in index_script
    assert 'println("__MSWEA_JOERN_JSON_END__")' in index_script


def test_docker_exec_query_script_uses_json_encoded_scala_body(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": str(tmp_path)})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    script = client._query_script('println(ujson.write(ujson.Obj("ok" -> ujson.True), 0))')

    assert 'script_content = "importCpg(' in script
    assert 'import io.shiftleft.semanticcpg.language.*' in script
    assert 'println(ujson.write(ujson.Obj(\\"ok\\" -> ujson.True), 0))' in script
    assert '"--script", script_path' in script
    assert '"--runBefore", run_before' not in script
    assert 'def emit(payload: ujson.Value)' not in script
    assert 'importCode = false' not in script
    assert 'import ujson' not in script
    assert 'val cpg = cpg' not in script
    assert 'println(\\"__MSWEA_JOERN_JSON_START__\\")' in script
    assert 'println(\\"__MSWEA_JOERN_JSON_END__\\")' in script
    assert "case e: Throwable" in script
    assert 'println(ujson.write(ujson.Obj(\\"ok\\" -> ujson.True), 0))' in script


def test_docker_exec_joern_query_templates_use_safe_line_number_conversion(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": str(tmp_path)})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env)
    client._ensure_bootstrap = AsyncMock()
    captured: list[str] = []

    def fake_invoke(script, *, timeout, op_name="command"):
        captured.append(script)
        return {"ok": True, "backend": "joern", "results": [], "paths": []}

    client._invoke = fake_invoke

    asyncio.run(client.dataflow_slice(file_path="app.c", line_start=1, line_end=10))
    asyncio.run(client.trace_taint_flow(file_path="app.c", line_start=1, line_end=10))
    asyncio.run(client.find_reachable_sinks(file_path="app.c"))
    asyncio.run(client.find_control_dependencies(file_path="app.c", line_start=1, line_end=10))
    asyncio.run(client.find_error_paths(file_path="app.c"))

    script = "\n".join(captured)
    assert "def _lineDouble(line: Any): Double = line match" in script
    assert "case Some(value) => _lineDouble(value)" in script
    assert "case value: java.lang.Number => value.doubleValue" in script
    assert "_lineDouble(n.lineNumber)" in script
    assert "_lineDouble(src.lineNumber)" in script
    assert "_lineDouble(sink.lineNumber)" in script
    assert "val nodes = if" not in script
    assert "val results =" in script
    assert 'ujson.Arr.from(cpg.identifier.name(\\"\\").take(resultLimit).map(n => ujson.Obj(' in script
    assert 'ujson.Arr.from(cpg.file.name(\\".*app.c\\").ast.isCall' in script
    assert '\\"label\\" -> ujson.Str(\\"identifier\\")' in script
    assert '\\"label\\" -> ujson.Str(\\"call\\")' in script
    assert "def _lineDouble(line: Option[Integer])" not in script
    assert "Option(n.lineNumber)" not in script
    assert "Option(src.lineNumber)" not in script
    assert "Option(sink.lineNumber)" not in script
    assert ".toString.toDouble" not in script


def test_host_joern_query_template_omits_legacy_console_prelude():
    query = _joern_query_template(
        cpg_var="cpg",
        query_body='println(ujson.write(Map("ok" -> true)))',
    )

    assert 'importCpg("__CPG_PATH__")' in query
    assert "import io.shiftleft.semanticcpg.language.*" in query
    assert "def _lineInt(line: Option[Integer]): Int" in query
    assert 'println(ujson.write(Map("ok" -> true)))' in query
    assert "importCode = false" not in query
    assert "import ujson" not in query
    assert "val cpg = cpg" not in query


def test_docker_exec_find_control_dependencies_uses_control_structure_filtering(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": str(tmp_path)})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env)
    client._ensure_bootstrap = AsyncMock()
    captured = {}

    def fake_invoke(script, *, timeout, op_name="command"):
        captured["script"] = script
        captured["timeout"] = timeout
        captured["op_name"] = op_name
        return {"ok": True, "backend": "joern", "results": [], "paths": []}

    client._invoke = fake_invoke

    asyncio.run(
        client.find_control_dependencies(
            file_path="app.py",
            symbol="username",
            line_start=2,
            line_end=4,
        )
    )

    script = captured["script"]
    assert captured["op_name"] == "find_control_dependencies"
    assert 'where(_.file.name(\\".*app.py\\"))' in script
    assert 'filter(n => \\"username\\".isEmpty || Option(n.code).getOrElse(\\"\\").matches(\\".*username.*\\"))' in script
    assert 'ujson.Arr.from(controls)' in script
    assert 'println(ujson.write(payload, 0))' in script
    assert "controlStructureType" in script


def test_docker_exec_ensure_index_script_persists_overlay_failure_sentinel(tmp_path):
    """The embedded ensure-index Python wrapper must:

      1) compile cleanly after the persistent-failure-sentinel changes;
      2) contain the ``cpg.failed.json`` sentinel logic;
      3) write that sentinel only on overlay-marker parse failures so we
         short-circuit subsequent ``ensure_indexed`` calls instead of paying
         the joern-parse + JVM warmup cost only to replay the same Java
         traceback for every retrieval / trace iteration on a project that
         hits a known Joern bug (e.g. mruby ``RUBYSRC`` ``ReachingDefPass``).
    """
    env = type(
        "E",
        (),
        {
            "config": type("C", (), {"cwd": "/src/mruby"})(),
            "execute_internal": lambda *args, **kwargs: None,
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    script = client._ensure_index_script(force=False)
    body = script.split("python3 - <<'PY'\n", 1)[1].rsplit("PY", 1)[0]
    # Wrapper must remain valid Python after any future edits.
    compile(body, "<embedded-ensure-index>", "exec")

    # Sentinel logic must be wired in:
    assert "cpg.failed.json" in script
    assert "failed_sentinel_path" in script
    assert "cached_failure" in script
    # Sentinel must be invalidated on a successful re-parse.
    assert "failed_sentinel_path.unlink" in script
    # We only persist overlay-marker failures (not transient parse errors).
    assert "Applying default overlays" in script
    assert "ReachingDefPass failed" in script
    # The sentinel key set the rest of the client expects:
    for key in (
        '"requested_language"',
        '"error_kind"',
        '"joern_structural_ok"',
        '"joern_dataflow_ok"',
        '"joern_load_mode"',
    ):
        assert key in script, f"missing sentinel key {key!r} in ensure-index script"


def test_docker_exec_ensure_indexed_failure_marks_index_capabilities_unavailable(tmp_path):
    """Regression: when ``joern-parse`` itself crashes with overlay markers
    (mruby/RUBYSRC ``ReachingDefPass`` -> ``MethodParameterOut`` bug), the
    failure dict must populate ``joern_*_ok`` flags.  Otherwise the existing
    ``dataflow_slice``/``trace_taint_flow`` capability guards (which read
    ``self._index_status.get("joern_dataflow_ok") is False``) silently fall
    through and re-spawn Joern only to replay the same Java traceback.
    """
    parse_overlay_error = "\n".join(
        [
            "Parsing code at: /src/mruby - language: `RUBYSRC`",
            "[+] Applying default overlays",
            "ERROR ReachingDefPass Pass io.joern.dataflowengineoss.passes.reachingdef.ReachingDefPass failed",
            "java.util.NoSuchElementException: key not found:"
            " io.shiftleft.codepropertygraph.generated.nodes.MethodParameterOut",
        ]
    )
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {"returncode": 1, "output": parse_overlay_error},
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)
    client._bootstrap_status = {"ok": True, "status": "ready"}

    result = asyncio.run(client.ensure_indexed(tmp_path, force=True))

    assert result["ok"] is False
    assert result["status"] == "degraded"
    assert result["error_kind"] == "overlay_failure"
    assert result["phase"] == "parse"
    assert result["joern_structural_ok"] is False
    assert result["joern_dataflow_ok"] is False
    assert result["joern_load_mode"] == ""

    # Subsequent dataflow query MUST short-circuit via the capability guard
    # without invoking Joern again.  We assert this by replacing
    # ``execute_internal`` with a tripwire that fails the test if it runs.
    def _tripwire(*_args, **_kwargs):  # pragma: no cover - failure path
        raise AssertionError("dataflow_slice must not invoke Joern when joern_dataflow_ok=False")

    env.execute_internal = _tripwire  # type: ignore[attr-defined]
    blocked = asyncio.run(client.dataflow_slice(symbol="njs_vmcode_interpreter"))
    assert blocked["ok"] is False
    # Either the terminal-failure cache (preserves the original
    # ``overlay_failure`` kind) or the structural-only capability guard is
    # acceptable — both represent a successful short-circuit that did NOT
    # spawn Joern again.
    assert blocked["error_kind"] in {"overlay_failure", "dataflow_unavailable"}
    assert blocked.get("joern_dataflow_ok") is False


def test_docker_exec_query_overlay_failure_self_heals_index_status(tmp_path):
    """Regression: when ``ensure_indexed`` succeeds but a subsequent dataflow
    query lazy-loads overlays and crashes, ``_index_status`` must absorb the
    verdict so the *next* dataflow query is blocked instead of re-spawning
    Joern.
    """
    overlay_error_payload = "\n".join(
        [
            "__MSWEA_JOERN_JSON_START__",
            json.dumps(
                {
                    "ok": False,
                    "status": "error",
                    "error": (
                        "[+] Applying default overlays\n"
                        "ERROR ReachingDefPass Pass io.joern.dataflowengineoss.passes.reachingdef.ReachingDefPass failed\n"
                        "java.util.NoSuchElementException: key not found: MethodParameterOut"
                    ),
                }
            ),
            "__MSWEA_JOERN_JSON_END__",
        ]
    )

    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {"returncode": 1, "output": overlay_error_payload},
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)
    client._bootstrap_status = {"ok": True, "status": "ready"}
    # Pretend ensure_indexed already populated capability state to "all ok".
    client._index_status = {"joern_structural_ok": True, "joern_dataflow_ok": True, "joern_load_mode": "full"}

    first = asyncio.run(client.dataflow_slice(symbol="x"))
    assert first["error_kind"] == "overlay_failure"

    # ``_index_status`` should now reflect the post-failure verdict so the
    # second call is short-circuited locally.
    assert client._index_status["joern_dataflow_ok"] is False
    assert client._index_status["joern_load_mode"] == "structural_only"

    invoked = {"count": 0}

    def _tripwire(*_args, **_kwargs):  # pragma: no cover - failure path
        invoked["count"] += 1
        return {"returncode": 1, "output": overlay_error_payload}

    env.execute_internal = _tripwire  # type: ignore[attr-defined]
    second = asyncio.run(client.dataflow_slice(symbol="x"))
    assert second["error_kind"] == "dataflow_unavailable"
    assert invoked["count"] == 0, "dataflow_slice must not re-invoke Joern after first overlay failure"


def test_docker_exec_invoke_summarizes_overlay_failure(tmp_path):
    overlay_error = "\n".join(
        [
            "__MSWEA_JOERN_JSON_START__",
            json.dumps(
                {
                    "ok": False,
                    "status": "error",
                    "error": (
                        "Parsing code at: /src/mruby - language: `RUBYSRC`\n"
                        "[+] Applying default overlays\n"
                        "ERROR ReachingDefPass Pass io.joern.dataflowengineoss.passes.reachingdef.ReachingDefPass failed\n"
                        "java.util.NoSuchElementException: key not found: MethodParameterOut"
                    ),
                }
            ),
            "__MSWEA_JOERN_JSON_END__",
        ]
    )
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {"returncode": 1, "output": overlay_error},
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1)

    assert result["ok"] is False
    assert result["status"] == "degraded"
    assert result["error_kind"] == "overlay_failure"
    assert result["fallback_used"] is True
    assert result["error"] == "joern default overlays failed during query-time CPG load; falling back to non-Joern analysis"
    assert "ReachingDefPass failed" in result["raw_error"]
    assert result["operation"] == "command"
    # Overlay diagnostic must surface the language banner + JVM exception class
    # so users can tell the actual root cause (e.g. mruby's RUBYSRC frontend
    # hitting a known Joern bug) without grepping the runner log.
    assert "overlay_diagnostic" in result
    assert "Parsing code at" in result["overlay_diagnostic"]
    assert "key not found: MethodParameterOut" in result["overlay_diagnostic"]
    # Excerpt should include enough lines to see the JVM exception class.
    excerpt = "\n".join(result["error_excerpt"])
    assert "key not found" in excerpt or "NoSuchElementException" in excerpt


def test_docker_exec_invoke_skips_tmp_script_noise_in_error_summary(tmp_path):
    noisy_error = "\n".join(
        [
            "executing /tmp/tmp5eqiiklx.sc",
            "java.lang.RuntimeException: query failed",
            "ERROR overflowdb.BatchedUpdate$ - cannot create edge",
            "Caused by: java.util.NoSuchElementException: key not found: MethodParameterOut",
        ]
    )
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {"returncode": 1, "output": noisy_error},
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1, op_name="dataflow_slice")

    assert result["ok"] is False
    assert result["operation"] == "dataflow_slice"
    assert "executing /tmp/" not in result["error"]
    assert "java.lang.RuntimeException: query failed" in result["error"]
    assert "MethodParameterOut" in result["error"]


def test_docker_exec_invoke_prioritizes_numberformat_exception_over_joern_noise(tmp_path):
    noisy_error = "\n".join(
        [
            "executing /tmp/tmpbwrg380y.sc",
            "Creating project `cpg-query` for CPG at `/opt/joern-cache/6422d6077ee1ffcb/cpg.bin`",
            "Project with name cpg-query already exists - overwriting",
            "Creating working copy of CPG to be safe",
            "Loading base CPG from: /src/njs",
            'java.lang.NumberFormatException: For input string: "Some(1564)"',
            "at scala.util.Try$.apply(Try.scala:217)",
        ]
    )
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {"returncode": 1, "output": noisy_error},
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1, op_name="find_error_paths")

    assert result["ok"] is False
    assert result["operation"] == "find_error_paths"
    assert 'java.lang.NumberFormatException: For input string: "Some(1564)"' in result["error"]
    assert result["error_excerpt"][0] == 'java.lang.NumberFormatException: For input string: "Some(1564)"'
    assert all("Creating working copy" not in line for line in result["error_excerpt"])
    assert all("Project with name" not in line for line in result["error_excerpt"])


def test_select_joern_error_lines_filters_safe_copy_noise():
    detail = "\n".join(
        [
            "Creating working copy of CPG to be safe",
            "Project with name cpg-query already exists - overwriting",
            'java.lang.NumberFormatException: For input string: "Some(1564)"',
            "at scala.util.Try$.apply(Try.scala:217)",
        ]
    )

    selected = _select_joern_error_lines(detail, max_lines=2)

    assert selected == [
        'java.lang.NumberFormatException: For input string: "Some(1564)"',
        "at scala.util.Try$.apply(Try.scala:217)",
    ]


def test_docker_exec_invoke_builds_compact_compile_error_excerpt(tmp_path):
    compile_error = "\n".join(
        [
            'Exception in thread "main" replpp.scripting.NonForkingScriptRunner$$anon$1: error during script execution: Error during compilation: Errors encountered during compilation - try `--verbose` for more output',
            "1 error found",
            "src.java:12: value foo is not a member of bar",
            "    | foo.bar()",
            "    |^",
        ]
    )
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {"returncode": 1, "output": compile_error},
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1, op_name="find_error_paths")

    assert result["ok"] is False
    assert result["operation"] == "find_error_paths"
    assert "Error during compilation" in result["error"]
    assert "1 error found" not in result["error"]
    assert result["error_excerpt"]
    assert any("src.java:12" in line for line in result["error_excerpt"])
    assert all("|^" not in line for line in result["error_excerpt"])


def test_host_find_control_dependencies_uses_control_structure_filtering(tmp_path):
    client = JoernClient(tmp_path)
    client._run_query = AsyncMock(return_value={"ok": True, "backend": "joern", "results": [], "paths": []})

    asyncio.run(
        client.find_control_dependencies(
            file_path="app.py",
            symbol="username",
            line_start=2,
            line_end=4,
        )
    )

    query = client._run_query.await_args.args[0]
    assert '.where(_.file.name(".*app.py"))' in query
    assert '.filter(n => "username".isEmpty || Option(n.code).getOrElse("").matches(".*username.*"))' in query
    assert "_lineInt(n.lineNumber)" in query
    assert "Option(n.lineNumber)" not in query
    assert "controlStructureType" in query


def test_host_joern_run_query_reads_json_from_stderr(tmp_path):
    client = JoernClient(tmp_path)
    client.ensure_indexed = AsyncMock(return_value={"ok": True, "cpg_path": str(tmp_path / "demo.cpg.bin")})

    with patch(
        "minisweagent.security.backends.joern_client.asyncio.to_thread",
        AsyncMock(
            return_value=SimpleNamespace(
                returncode=0,
                stdout="",
                stderr=json.dumps({"backend": "joern", "results": [{"code": "sink()"}]}),
            )
        ),
    ):
        result = asyncio.run(client._run_query('println(ujson.write(Map("backend" -> "joern")))', op_name="dataflow_slice"))

    assert result["ok"] is True
    assert result["found"] is True
    assert result["operation"] == "dataflow_slice"


def test_host_joern_run_query_returns_missing_payload_failure_with_operation_metadata(tmp_path):
    client = JoernClient(tmp_path)
    client.ensure_indexed = AsyncMock(return_value={"ok": True, "cpg_path": str(tmp_path / "demo.cpg.bin")})

    with patch(
        "minisweagent.security.backends.joern_client.asyncio.to_thread",
        AsyncMock(
            return_value=SimpleNamespace(
                returncode=0,
                stdout="Joern shell banner\nstill no payload\n",
                stderr="",
            )
        ),
    ):
        result = asyncio.run(client._run_query("println(\"done\")", op_name="find_control_dependencies"))

    assert result["ok"] is False
    assert result["error"] == "missing_json_payload"
    assert result["error_kind"] == "missing_payload"
    assert result["operation"] == "find_control_dependencies"
    assert result["error_excerpt"]
    status = client.get_last_operation_status("find_control_dependencies")
    assert status is not None
    assert status["error"] == "missing_json_payload"
    assert status["error_kind"] == "missing_payload"


def test_host_ensure_indexed_caches_terminal_failure(tmp_path):
    client = JoernClient(tmp_path)

    with (
        patch.object(JoernClient, "is_available", return_value=True),
        patch(
            "minisweagent.security.backends.joern_client.asyncio.to_thread",
            AsyncMock(
                return_value=SimpleNamespace(
                    returncode=1,
                    stdout="",
                    stderr="ERROR ReachingDefPass failed",
                )
            ),
        ) as to_thread,
    ):
        first = asyncio.run(client.ensure_indexed(tmp_path))
        second = asyncio.run(client.ensure_indexed(tmp_path))

    assert first["ok"] is False
    assert second["ok"] is False
    assert first["error_kind"] == "overlay_failure"
    assert second["error_kind"] == "overlay_failure"
    assert to_thread.await_count == 1


def test_host_ensure_indexed_fails_when_stats_are_not_queryable(tmp_path):
    client = JoernClient(tmp_path)

    with (
        patch.object(JoernClient, "is_available", return_value=True),
        patch(
            "minisweagent.security.backends.joern_client.asyncio.to_thread",
            AsyncMock(
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="",
                )
            ),
        ),
        patch.object(
            client,
            "_collect_index_stats",
            AsyncMock(return_value={"stats_ok": False, "stats_error": "Applying default overlays", "health_phase": "cpg_load"}),
        ),
    ):
        result = asyncio.run(client.ensure_indexed(tmp_path))

    assert result["ok"] is False
    assert result["status"] == "degraded"
    assert result["error_kind"] == "overlay_failure"
    assert result["health_phase"] == "cpg_load"
    assert result["stats_ok"] is False
    assert "queryable" in result["error"] or "overlays" in result["error"]


def test_host_ensure_indexed_passes_requested_language_to_parse(tmp_path):
    client = JoernClient(tmp_path, joern_language="c")

    with (
        patch.object(JoernClient, "is_available", return_value=True),
        patch(
            "minisweagent.security.backends.joern_client.asyncio.to_thread",
            AsyncMock(
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="",
                )
            ),
        ) as to_thread,
        patch.object(
            client,
            "_collect_index_stats",
            AsyncMock(
                return_value={
                    "stats_ok": True,
                    "file_count": 5,
                    "method_count": 10,
                    "call_count": 15,
                    "language": "NEWC",
                    "empty_graph": False,
                    "health_phase": "queryable",
                }
            ),
        ),
    ):
        result = asyncio.run(client.ensure_indexed(tmp_path, force=True))

    parse_command = to_thread.await_args.args[1]
    assert parse_command[:2] == ["joern-parse", str(tmp_path)]
    assert "--language" in parse_command
    assert "c" in parse_command
    assert result["requested_language"] == "c"


def test_host_collect_index_stats_uses_typed_ujson_payload(tmp_path):
    client = JoernClient(tmp_path)
    cpg_path = tmp_path / "demo.cpg.bin"
    cpg_path.write_text("stub", encoding="utf-8")

    with patch(
        "minisweagent.security.backends.joern_client.asyncio.to_thread",
        AsyncMock(
            return_value=SimpleNamespace(
                returncode=0,
                stdout='{"file_count":145,"method_count":2315,"call_count":79636,"language":"NEWC","root":"/src/njs","hash":"abc"}',
                stderr="",
            )
        ),
    ):
        result = asyncio.run(client._collect_index_stats(cpg_path))

    script = cpg_path.with_suffix(".stats.sc").read_text(encoding="utf-8")
    assert 'val payload = ujson.Obj(' in script
    assert 'ujson.Num(fileCount.toDouble)' in script
    assert 'ujson.Str(language)' in script
    assert 'println(ujson.write(payload, 0))' in script
    assert result["stats_ok"] is True
    assert result["file_count"] == 145


def test_host_ensure_indexed_marks_empty_graph_unhealthy(tmp_path):
    client = JoernClient(tmp_path)

    with (
        patch.object(JoernClient, "is_available", return_value=True),
        patch(
            "minisweagent.security.backends.joern_client.asyncio.to_thread",
            AsyncMock(
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="",
                )
            ),
        ),
        patch.object(
            client,
            "_collect_index_stats",
            AsyncMock(
                return_value={
                    "stats_ok": True,
                    "file_count": 0,
                    "method_count": 0,
                    "call_count": 0,
                    "language": "JSSRC",
                    "empty_graph": True,
                    "health_phase": "queryable",
                }
            ),
        ),
    ):
        result = asyncio.run(client.ensure_indexed(tmp_path, force=True))

    assert result["ok"] is False
    assert result["status"] == "degraded"
    assert result["error_kind"] == "empty_graph"
    assert result["health_phase"] == "empty_graph"
    assert "wrong frontend" in result["error"]
    assert "detected=JSSRC" in result["detail"]


def test_host_ensure_indexed_rebuilds_when_requested_language_changes(tmp_path):
    client = JoernClient(tmp_path, joern_language="c")
    cache_root = tmp_path / ".mini-swe-agent" / "joern"
    cache_root.mkdir(parents=True, exist_ok=True)
    cpg_path = cache_root / "fdedc0de.cpg.bin"
    meta_path = cache_root / "fdedc0de.cpg.meta.json"
    # Align with the real cache key path to avoid depending on helper internals in the assertion target.
    cpg_path = cache_root / f"{tmp_path}".replace("\\", "_").replace(":", "").replace("/", "_")
    cpg_path = cache_root / (cpg_path.name + ".cpg.bin")
    meta_path = cpg_path.with_suffix(".meta.json")
    cpg_path.write_text("stale", encoding="utf-8")
    meta_path.write_text(json.dumps({"cache_version": 1, "project_root": str(tmp_path), "requested_language": ""}), encoding="utf-8")

    real_cpg_path = cache_root / f"{__import__('hashlib').sha256(str(tmp_path).encode('utf-8')).hexdigest()[:16]}.cpg.bin"
    real_meta_path = real_cpg_path.with_suffix(".meta.json")
    if real_cpg_path != cpg_path:
        real_cpg_path.write_text("stale", encoding="utf-8")
        real_meta_path.write_text(
            json.dumps({"cache_version": 1, "project_root": str(tmp_path), "requested_language": ""}),
            encoding="utf-8",
        )

    with (
        patch.object(JoernClient, "is_available", return_value=True),
        patch(
            "minisweagent.security.backends.joern_client.asyncio.to_thread",
            AsyncMock(
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="",
                )
            ),
        ) as to_thread,
        patch.object(
            client,
            "_collect_index_stats",
            AsyncMock(
                return_value={
                    "stats_ok": True,
                    "file_count": 5,
                    "method_count": 10,
                    "call_count": 15,
                    "language": "NEWC",
                    "empty_graph": False,
                    "health_phase": "queryable",
                }
            ),
        ),
    ):
        result = asyncio.run(client.ensure_indexed(tmp_path, force=False))

    assert to_thread.await_count == 1
    assert result["requested_language"] == "c"
    assert json.loads(real_meta_path.read_text(encoding="utf-8"))["requested_language"] == "c"


def test_docker_exec_invoke_marks_stats_failure_as_unhealthy(tmp_path):
    payload = {
        "ok": True,
        "status": "ready",
        "cpg_path": "/tmp/cpg.bin",
        "stats_ok": False,
        "stats_error": "Applying default overlays",
    }
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {
                "returncode": 0,
                "output": "__MSWEA_JOERN_JSON_START__\n" + json.dumps(payload) + "\n__MSWEA_JOERN_JSON_END__\n",
            },
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1, op_name="ensure_indexed")

    assert result["ok"] is False
    assert result["status"] == "degraded"
    assert result["health_phase"] == "cpg_load"
    assert result["error_kind"] == "cpg_load_failure"


def test_docker_exec_invoke_marks_empty_graph_as_unhealthy(tmp_path):
    payload = {
        "ok": True,
        "status": "ready",
        "cpg_path": "/tmp/cpg.bin",
        "stats_ok": True,
        "file_count": 0,
        "method_count": 0,
        "call_count": 0,
        "language": "JSSRC",
        "empty_graph": True,
    }
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {
                "returncode": 0,
                "output": "__MSWEA_JOERN_JSON_START__\n" + json.dumps(payload) + "\n__MSWEA_JOERN_JSON_END__\n",
            },
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1, op_name="ensure_indexed")

    assert result["ok"] is False
    assert result["status"] == "degraded"
    assert result["health_phase"] == "empty_graph"
    assert result["error_kind"] == "empty_graph"
    assert "detected=JSSRC" in result["detail"]


def test_docker_exec_invoke_returns_missing_payload_failure_on_success_without_json(tmp_path):
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {
                "returncode": 0,
                "output": "executing /tmp/query.sc\nquery produced no json\n",
                "exception_info": "",
            },
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1, op_name="dataflow_slice")

    assert result["ok"] is False
    assert result["error"] == "missing_json_payload"
    assert result["error_kind"] == "missing_payload"
    assert result["operation"] == "dataflow_slice"
    assert result["error_excerpt"]


def test_trace_tools_disable_joern_after_terminal_failure(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text("def render_profile(request):\n    return request.args['name']\n", encoding="utf-8")
    candidate = CandidateLocation(file_path="app.py", symbol="render_profile", line_start=1, line_end=2, confidence=0.9)
    request = TraceRequest(
        candidate_id="cand:1",
        candidate=candidate,
        intent=TaskIntent(vulnerability_family="sqli"),
        task="trace",
        project_root=str(tmp_path),
        trace_scope="inter_procedural",
    )
    joern_client = AsyncMock()
    backend = HeuristicTraceBackend(joern_client=joern_client)
    backend.dataflow_slice = AsyncMock(
        return_value={
            "backend": "joern",
            "status": "degraded",
            "error": "joern default overlays failed during CPG creation; falling back to non-Joern analysis",
            "error_kind": "overlay_failure",
            "fallback_used": True,
            "results": [],
            "paths": [],
            "ok": False,
        }
    )
    backend.find_control_dependencies = AsyncMock(return_value={"backend": "joern", "status": "ready", "results": [], "ok": True})

    tools = make_trace_tools(
        backend=backend,
        retrieval_backend=None,
        joern_client=joern_client,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
        degradation_notices=[],
    )
    tool_map = {s["function"]["name"]: fn for s, fn in tools}

    first = json.loads(asyncio.run(tool_map["dataflow_slice"](symbol="render_profile")))
    second = json.loads(asyncio.run(tool_map["find_control_dependencies"](file_path="app.py", symbol="render_profile")))

    assert first["error_kind"] == "overlay_failure"
    assert second["error_kind"] == "disabled_for_run"
    backend.find_control_dependencies.assert_not_awaited()


def test_docker_exec_ensure_index_script_passes_requested_language(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": str(tmp_path)})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env, joern_language="c")

    script = client._ensure_index_script(force=False)

    assert 'requested_language = "c"' in script
    assert 'parse_command.extend(["--language", requested_language])' in script


def test_docker_exec_ensure_index_script_can_detect_language_in_container(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": "/src/njs"})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env, joern_language="")

    script = client._ensure_index_script(force=False)

    assert "if not requested_language:" in script
    assert "requested_language, language_reason = detect_language(project_root)" in script
    assert '".c": 4' in script
    assert '".js": 1' in script
    assert '"language_reason": language_reason' in script


def test_docker_exec_ensure_index_script_tracks_cache_metadata(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": "/src/njs"})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env, joern_language="")

    script = client._ensure_index_script(force=False)

    assert 'metadata_path = project_cache / "cpg.meta.json"' in script
    assert 'cache_matches = cpg_path.exists() and cached_meta == expected_meta' in script
    assert 'should_rebuild = False or not cpg_path.exists() or not cache_matches' in script
    assert 'metadata_path.write_text(json.dumps(expected_meta), encoding="utf-8")' in script


def test_docker_exec_ensure_index_script_uses_typed_ujson_stats_payload(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": "/src/njs"})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env, joern_language="")

    script = client._ensure_index_script(force=False)

    assert 'val payload = ujson.Obj(' in script
    assert 'ujson.Num(fileCount.toDouble)' in script
    assert 'ujson.Str(language)' in script
    assert 'println(ujson.write(payload, 0))' in script
    assert 'ujson.write(Map("file_count"' not in script


def test_docker_exec_ensure_index_script_uses_tolerant_stats_json_extraction(tmp_path):
    env = type("Env", (), {"config": type("Cfg", (), {"cwd": "/src/njs"})(), "execute_internal": lambda *args, **kwargs: None})()
    client = DockerExecJoernClient(tmp_path, execution_env=env, joern_language="")

    script = client._ensure_index_script(force=False)

    assert "def extract_json_payload(output: str):" in script
    assert 'stats_payload = extract_json_payload(stats_result.stdout or "") or {}' in script
    assert '.split("__MSWEA_JOERN_JSON_START__", 1)[1].split("__MSWEA_JOERN_JSON_END__", 1)[0].strip()' in script
    assert 'payload = (stats_result.stdout or "").split(' not in script


def test_docker_exec_invoke_parses_multiline_json_payload_on_success(tmp_path):
    multiline_json = '{\n  "backend": "joern",\n  "results": []\n}\n'
    env = type(
        "Env",
        (),
        {
            "config": type("Cfg", (), {"cwd": str(tmp_path)})(),
            "execute_internal": lambda *args, **kwargs: {
                "returncode": 0,
                "output": multiline_json,
                "exception_info": "",
            },
        },
    )()
    client = DockerExecJoernClient(tmp_path, execution_env=env)

    result = client._invoke("echo test", timeout=1, op_name="find_control_dependencies")

    assert result["backend"] == "joern"
    assert result["results"] == []
    assert result["operation"] == "find_control_dependencies"
    assert result["status"] == "ready"
    assert result["ok"] is True
    assert result.get("error", "") == ""
