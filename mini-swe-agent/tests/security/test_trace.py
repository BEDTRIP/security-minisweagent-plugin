import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from minisweagent.security.agent_tools.trace_tools import (
    filter_reachable_sinks,
    filter_sink_records,
    make_trace_tools,
)
from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
from minisweagent.security.models import (
    CandidateLocation,
    CrashAnchor,
    TaskIntent,
    TraceNode,
    TraceRequest,
)
from minisweagent.security.trace import (
    _TRACE_MAX_STEPS,
    TraceSubagent,
    _build_trace_message,
    _remember_backend_degradation,
)


def test_trace_max_steps_budget_at_least_matches_retrieval():
    """Regression guard: trace uses the heaviest tools in the pipeline.

    With max_steps=8 the LLM frequently exhausted the budget on context
    gathering + deep dataflow probes before any add_trace_node call,
    forcing skeleton-only/partial fallbacks downstream.  Keep the trace
    budget at least at parity with the retrieval loop (12).
    """

    assert _TRACE_MAX_STEPS >= 12, (
        "trace subagent must have enough steps for context + deep tools "
        "(dataflow_slice, trace_taint_flow, find_reachable_sinks, "
        "find_control_dependencies, find_error_paths) + add_trace_node + _finish"
    )


def test_trace_subagent_builds_partial_or_complete_chain(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "\n".join(
            [
                "def render_profile(request, cursor):",
                "    username = request.args['name']",
                "    query = \"SELECT * FROM users WHERE name = '%s'\" % username",
                "    return cursor.execute(query)",
            ]
        ),
        encoding="utf-8",
    )
    result = asyncio.run(
        TraceSubagent().run(
            TraceRequest(
                project_root=str(tmp_path),
                task="find sql injection",
                intent=TaskIntent(vulnerability_family="sqli"),
                candidate_id="cand_1",
                candidate=CandidateLocation(
                    file_path="app.py", symbol="render_profile", line_start=3, line_end=4
                ),
            )
        )
    )

    assert result.trace_status in {"partial", "complete"}
    assert result.trace_nodes
    assert result.sink_nodes or result.missing_links


def test_trace_backend_reads_container_source_when_host_path_missing(tmp_path):
    calls: list[dict[str, object]] = []

    def execute_internal(command, *, cwd=None, timeout=None):
        calls.append({"command": command, "cwd": cwd, "timeout": timeout})
        return {"returncode": 0, "output": "int njs_vmcode_interpreter(void) { return 0; }\n"}

    env = SimpleNamespace(
        config=SimpleNamespace(cwd="/src/njs"),
        execute_internal=execute_internal,
    )
    backend = HeuristicTraceBackend(execution_env=env)
    backend.set_project_root(tmp_path / "host-missing")

    content = backend.read_file(tmp_path / "host-missing" / "src" / "njs_vmcode.c")

    assert "njs_vmcode_interpreter" in content
    assert calls
    assert "/src/njs/src/njs_vmcode.c" in str(calls[0]["command"])
    assert calls[0]["cwd"] == "/src/njs"


def test_trace_subagent_keeps_skeleton_when_llm_returns_no_tool_calls(tmp_path):
    source_file = tmp_path / "vm.c"
    source_file.write_text(
        "\n".join(
            [
                "int handle_request(Request *request) {",
                "    if (request == NULL) {",
                "        return -1;",
                "    }",
                "    return execute_query(request->name);",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    request = TraceRequest(
        project_root=str(tmp_path),
        task="investigate native crash",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_1",
        candidate=CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=5),
        trace_scope="inter_procedural",
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=True)
    fake_joern = AsyncMock()
    fake_joern.dataflow_slice = AsyncMock(
        return_value={"results": [{"code": "request->name", "line": 5, "label": "IDENTIFIER"}]}
    )
    fake_joern.find_control_dependencies = AsyncMock(
        return_value={"results": [{"code": "if (request == NULL)", "line": 2, "type": "IF"}]}
    )
    fake_joern.trace_taint_flow = AsyncMock(
        return_value={"paths": [{"source": "request", "sink": "execute_query(request->name)", "source_line": 1, "sink_line": 5}]}
    )
    fake_joern.find_error_paths = AsyncMock(
        return_value={"results": [{"code": "return -1;", "line": 3, "file": "vm.c"}]}
    )
    fake_joern.find_reachable_sinks = AsyncMock(return_value={"results": []})

    with patch.object(agent, "_get_joern_client", return_value=fake_joern):
        with patch("minisweagent.security.trace.run_agent_loop", AsyncMock(return_value={"_no_tool_calls": True})):
            result = asyncio.run(agent.run(request))

    assert result.trace_nodes
    assert result.metadata["llm_no_tool_calls"] is True
    assert result.metadata["skeleton_built"] is True
    assert any(node.kind == "source" for node in result.trace_nodes)
    assert any(node.kind in {"validator", "sanitizer"} for node in result.trace_nodes)
    assert any(node.kind == "sink" for node in result.trace_nodes)


def test_ready_joern_payload_does_not_create_backend_degradation_notice():
    notices: list[dict[str, object]] = []

    _remember_backend_degradation(
        notices,
        "dataflow_slice",
        {
            "backend": "joern",
            "operation": "dataflow_slice",
            "status": "ready",
            "error": "",
            "ok": False,
            "results": [],
        },
    )

    assert notices == []


def test_trace_subagent_uses_joern_first_skeleton_without_manual_nodes(tmp_path):
    source_file = tmp_path / "vm.c"
    source_file.write_text(
        "\n".join(
            [
                "int handle_request(Request *request) {",
                "    if (request == NULL) {",
                "        return -1;",
                "    }",
                "    return execute_query(request->name);",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_2",
        candidate=CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=5),
        trace_scope="inter_procedural",
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=True)
    fake_joern = AsyncMock()
    fake_joern.dataflow_slice = AsyncMock(
        return_value={"results": [{"code": "request->name", "line": 5, "label": "IDENTIFIER"}]}
    )
    fake_joern.find_control_dependencies = AsyncMock(
        return_value={"results": [{"code": "if (request == NULL)", "line": 2, "type": "IF"}]}
    )
    fake_joern.trace_taint_flow = AsyncMock(
        return_value={"paths": [{"source": "request", "sink": "execute_query(request->name)", "source_line": 1, "sink_line": 5}]}
    )
    fake_joern.find_error_paths = AsyncMock(
        return_value={"results": [{"code": "return -1;", "line": 3, "file": "vm.c"}]}
    )
    fake_joern.find_reachable_sinks = AsyncMock(return_value={"results": []})

    with patch.object(agent, "_get_joern_client", return_value=fake_joern):
        with patch(
            "minisweagent.security.trace.run_agent_loop",
            AsyncMock(
                return_value={
                    "trace_status": "complete",
                    "trace_confidence": 0.88,
                    "summary": "Primary chain runs from request to execute_query.",
                }
            ),
        ):
            result = asyncio.run(agent.run(request))

    # A4 + B7 contract: when the LLM never calls add_trace_node, the trace is
    # skeleton-only. Even an LLM "complete + 0.88" claim must be demoted to
    # `partial` with confidence ≤ 0.30 so verification does not auto-confirm
    # heuristic-only signals.
    assert result.trace_status == "partial"
    assert result.trace_confidence <= 0.30
    assert result.metadata["skeleton_only"] is True
    assert result.metadata["skeleton_node_count"] >= 3
    assert any(node.kind == "source" for node in result.trace_nodes)
    assert any(node.kind == "sink" for node in result.trace_nodes)


def test_trace_tools_refinement_profile_hides_broad_exploration(tmp_path):
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=5)
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_3",
        candidate=candidate,
    )
    tools = make_trace_tools(
        backend=HeuristicTraceBackend(),
        retrieval_backend=RetrievalBackend(),
        joern_client=object(),
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
        tool_profile="refinement",
    )

    names = {schema["function"]["name"] for schema, _ in tools}
    assert "semantic_search" not in names
    assert "search_similar" not in names
    assert "pattern_lookup" not in names
    assert "search_symbol_refs" not in names
    assert "search_callers" not in names
    assert "search_callees" not in names
    assert "dataflow_slice" in names
    assert "find_control_dependencies" in names
    assert "read_enclosing_symbol" in names


def test_trace_subagent_records_joern_degradation_in_metadata(tmp_path):
    source_file = tmp_path / "vm.c"
    source_file.write_text(
        "\n".join(
            [
                "int handle_request(Request *request) {",
                "    return execute_query(request->name);",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_4",
        candidate=CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=2),
        trace_scope="inter_procedural",
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=True)
    degraded_payload = {
        "backend": "joern",
        "status": "degraded",
        "error": "joern default overlays failed during CPG creation; falling back to non-Joern analysis",
        "error_kind": "overlay_failure",
        "fallback_used": True,
        "results": [],
        "paths": [],
        "ok": False,
    }
    fake_joern = AsyncMock()
    fake_joern.dataflow_slice = AsyncMock(return_value=degraded_payload)
    fake_joern.find_control_dependencies = AsyncMock(return_value={"backend": "joern", "status": "ready", "results": [], "ok": True})
    fake_joern.trace_taint_flow = AsyncMock(return_value={"backend": "joern", "status": "ready", "paths": [], "ok": True})
    fake_joern.find_error_paths = AsyncMock(return_value={"backend": "joern", "status": "ready", "results": [], "ok": True})
    fake_joern.find_reachable_sinks = AsyncMock(return_value={"backend": "joern", "status": "ready", "results": [], "ok": True})

    with patch.object(agent, "_get_joern_client", return_value=fake_joern):
        with patch(
            "minisweagent.security.trace.run_agent_loop",
            AsyncMock(
                return_value={
                    "trace_status": "partial",
                    "trace_confidence": 0.3,
                    "summary": "Joern degraded during trace reconstruction.",
                }
            ),
        ):
            result = asyncio.run(agent.run(request))

    assert result.metadata["backend_degradations"]
    assert result.metadata["backend_degradations"][0]["operation"] == "dataflow_slice"
    assert any("joern dataflow_slice degraded" in item for item in result.missing_links)
    fake_joern.find_control_dependencies.assert_not_awaited()
    fake_joern.trace_taint_flow.assert_not_awaited()
    fake_joern.find_error_paths.assert_not_awaited()
    fake_joern.find_reachable_sinks.assert_not_awaited()


def test_trace_subagent_keeps_structural_joern_after_overlay_fallback(tmp_path):
    source_file = tmp_path / "vm.c"
    source_file.write_text(
        "\n".join(
            [
                "int handle_request(Request *request) {",
                "    if (request == NULL) return -1;",
                "    return execute_query(request->name);",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_partial",
        candidate=CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=3),
        trace_scope="inter_procedural",
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=True)
    fake_joern = AsyncMock()
    fake_joern.dataflow_slice = AsyncMock(
        return_value={
            "backend": "joern",
            "status": "unavailable",
            "error": "joern dataflow overlays are unavailable; structural-only Joern mode is active",
            "error_kind": "dataflow_unavailable",
            "fallback_used": True,
            "joern_structural_ok": True,
            "joern_dataflow_ok": False,
            "joern_load_mode": "structural_only",
            "results": [],
            "paths": [],
            "ok": False,
        }
    )
    fake_joern.find_control_dependencies = AsyncMock(
        return_value={"backend": "joern", "status": "ready", "results": [{"code": "if (request == NULL)"}], "ok": True}
    )
    fake_joern.trace_taint_flow = AsyncMock(return_value={"backend": "joern", "status": "unavailable", "paths": [], "ok": False, "error_kind": "dataflow_unavailable"})
    fake_joern.find_error_paths = AsyncMock(
        return_value={"backend": "joern", "status": "ready", "results": [{"code": "return -1;"}], "ok": True}
    )
    fake_joern.find_reachable_sinks = AsyncMock(return_value={"backend": "joern", "status": "ready", "results": [{"code": "execute_query"}], "ok": True})

    with patch.object(agent, "_get_joern_client", return_value=fake_joern):
        with patch(
            "minisweagent.security.trace.run_agent_loop",
            AsyncMock(
                return_value={
                    "trace_status": "partial",
                    "trace_confidence": 0.5,
                    "summary": "Structural Joern remained available.",
                }
            ),
        ):
            result = asyncio.run(agent.run(request))

    assert result.metadata["backend_degradations"]
    assert result.metadata["backend_degradations"][0]["error_kind"] == "dataflow_unavailable"
    fake_joern.find_control_dependencies.assert_awaited()


def test_trace_tools_shape_large_backend_payloads(tmp_path):
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=2)
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_shape",
        candidate=candidate,
    )
    backend = HeuristicTraceBackend()
    retrieval_backend = RetrievalBackend()
    oversized = {
        "backend": "mvs",
        "results": [
            {"file": "a.c", "code": "x" * 4000, "summary": "y" * 600},
            {"file": "b.c", "code": "z" * 4000, "summary": "w" * 600},
            {"file": "c.c", "code": "q" * 4000, "summary": "e" * 600},
            {"file": "d.c", "code": "r" * 4000, "summary": "t" * 600},
            {"file": "e.c", "code": "u" * 4000, "summary": "i" * 600},
            {"file": "f.c", "code": "o" * 4000, "summary": "p" * 600},
            {"file": "g.c", "code": "m" * 4000, "summary": "n" * 600},
        ],
    }
    retrieval_backend.kg_query = AsyncMock(return_value=oversized)
    tools = make_trace_tools(
        backend=backend,
        retrieval_backend=retrieval_backend,
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    handlers = {schema["function"]["name"]: fn for schema, fn in tools}

    payload = asyncio.run(handlers["kg_query"](entity="handle_request"))

    assert '"results_count": 7' in payload
    assert '"results_truncated": true' in payload
    assert len(payload) < 10_000


def test_trace_tools_read_symbol_context_reports_symbol_not_found(tmp_path):
    source_file = tmp_path / "vm.c"
    source_file.write_text("int handle_request(void) {\n  return 0;\n}\n", encoding="utf-8")
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=2)
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_missing_symbol",
        candidate=candidate,
    )
    tools = make_trace_tools(
        backend=HeuristicTraceBackend(),
        retrieval_backend=RetrievalBackend(),
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    handlers = {schema["function"]["name"]: fn for schema, fn in tools}

    payload = json.loads(asyncio.run(handlers["read_symbol_context"](file_path="vm.c", symbol="missing_symbol", radius=10)))

    assert payload["found"] is False
    assert payload["status"] == "symbol_not_found"
    assert payload["code"] == ""


def test_trace_tools_read_enclosing_symbol_reports_duplicate_request(tmp_path):
    source_file = tmp_path / "vm.c"
    source_file.write_text("int handle_request(void) {\n  return 0;\n}\n", encoding="utf-8")
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=2)
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_trace_dup",
        candidate=candidate,
    )
    tools = make_trace_tools(
        backend=HeuristicTraceBackend(),
        retrieval_backend=RetrievalBackend(),
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    handlers = {schema["function"]["name"]: fn for schema, fn in tools}

    first = json.loads(asyncio.run(handlers["read_enclosing_symbol"](file_path="vm.c", line_start=1, line_end=2)))
    second = json.loads(asyncio.run(handlers["read_enclosing_symbol"](file_path="vm.c", line_start=1, line_end=2)))

    assert first["status"] != "duplicate_request"
    assert second["status"] == "duplicate_request"


def test_read_candidate_context_clamps_wide_range_to_crash_anchor(tmp_path):
    """A1: Wide candidate ranges are clamped to ~_CANDIDATE_CONTEXT_MAX_LINES centred on the crash site."""
    source_file = tmp_path / "wide.c"
    source_file.write_text("\n".join(f"// line {i}" for i in range(1, 1001)) + "\n", encoding="utf-8")

    candidate = CandidateLocation(file_path="wide.c", symbol="huge", line_start=1, line_end=1000)
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace native crash",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_wide",
        candidate=candidate,
        crash_anchors=[CrashAnchor(file_path="wide.c", line=500, symbol="huge", frame=0)],
    )
    tools = make_trace_tools(
        backend=HeuristicTraceBackend(),
        retrieval_backend=RetrievalBackend(),
        joern_client=None,
        request=request,
        project_root=tmp_path,
        gathered_nodes=[],
    )
    handlers = {schema["function"]["name"]: fn for schema, fn in tools}

    payload = json.loads(asyncio.run(handlers["read_candidate_context"](radius=0)))

    assert payload.get("truncated_to_center") is True
    assert payload.get("original_line_start") == 1
    assert payload.get("original_line_end") == 1000
    # The window must be centred near the anchor line (500), not the original
    # midpoint of the candidate range.
    line_start = payload.get("line_start") or 0
    line_end = payload.get("line_end") or 0
    assert 460 <= line_start <= 500 <= line_end <= 540
    assert (line_end - line_start + 1) <= 100


def test_filter_reachable_sinks_drops_generic_syscalls_for_native_cve():
    payload = {
        "results": [
            {"name": "open", "file": "src/other/util.c", "line": 10},
            {"name": "njs_string_match", "file": "src/njs_string.c", "line": 1234},
            {"name": "open", "file": "src/njs_string.c", "line": 999},
        ]
    }
    filtered = filter_reachable_sinks(payload, "src/njs_string.c", "native_cve")
    names = [r["name"] for r in filtered["results"]]
    # Same-file `open` is preserved; cross-file `open` is dropped.
    assert "njs_string_match" in names
    assert "open" in names  # the same-file one
    files = [r.get("file") for r in filtered["results"]]
    assert "src/other/util.c" not in files
    assert filtered.get("results_filtered_out") == 1


def test_filter_sink_records_keeps_unscoped_records():
    """If the sink record has no file information we cannot disprove relevance."""
    records = [{"name": "open"}, {"name": "open", "file": "src/other.c"}]
    out = filter_sink_records(records, candidate_file="src/njs_string.c", vulnerability_family="native_cve")
    assert {"name": "open"} in out
    assert all(r.get("file") != "src/other.c" for r in out)


def test_trace_confidence_caps_when_no_source_node(tmp_path):
    """A4: trace_confidence drops when the trace has no source node."""
    backend = HeuristicTraceBackend()
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=5)
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_conf_no_source",
        candidate=candidate,
    )
    sink = TraceNode(node_id="n1", kind="sink", file_path="vm.c", summary="execute_query")
    other_sink = TraceNode(node_id="n2", kind="sink", file_path="vm.c", summary="another_sink")

    confidence = backend.trace_confidence("partial", [], [sink, other_sink], [], request)

    assert confidence <= 0.30


def test_trace_confidence_caps_when_sinks_in_unrelated_file(tmp_path):
    """A4: confidence is penalised when every sink lives in a different file."""
    backend = HeuristicTraceBackend()
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=5)
    request = TraceRequest(
        project_root=str(tmp_path),
        task="trace request flow",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_conf_cross",
        candidate=candidate,
    )
    source = TraceNode(node_id="s1", kind="source", file_path="vm.c", summary="request")
    sink = TraceNode(node_id="x1", kind="sink", file_path="other.c", summary="execute_query")

    confidence = backend.trace_confidence("partial", [source], [sink], [], request)

    assert confidence <= 0.30


def test_trace_subagent_caps_confidence_when_crash_site_source_unread(tmp_path):
    """When crash anchors exist but no LLM-added node carries the literal
    source statement at the crash site **and** the skeleton could not load
    the file either, the trace must be downgraded to ``partial`` with
    confidence <= 0.40 and ``crash_site_source_unread`` in ``missing_links``
    — verification must not be allowed to auto-confirm.

    The "no source available anywhere" leg is exercised by pointing the
    crash anchor at a file that does not exist on disk, so the skeleton's
    autofill path also fails and we fall back to the LLM-only signal.
    """
    request = TraceRequest(
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_uaf",
        candidate=CandidateLocation(
            file_path="vmcode.c", symbol="njs_vmcode_interpreter", line_start=1, line_end=3
        ),
        crash_anchors=[
            CrashAnchor(
                file_path="missing_vmcode.c",
                line=2,
                column=12,
                symbol="njs_vmcode_interpreter",
                frame=0,
                severity="SEGV",
                raw="#0 0x0 in njs_vmcode_interpreter missing_vmcode.c:2:12",
            )
        ],
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=False)

    with patch(
        "minisweagent.security.trace.run_agent_loop",
        AsyncMock(
            return_value={
                "trace_status": "complete",
                "trace_confidence": 0.85,
                "summary": "All good (allegedly).",
            }
        ),
    ):
        result = asyncio.run(agent.run(request))

    assert result.trace_status == "partial"
    assert result.trace_confidence <= 0.40
    assert "crash_site_source_unread" in result.missing_links
    assert result.metadata["crash_site_evidence_ok"] is False


def test_trace_subagent_skeleton_autofills_crash_site_source(tmp_path):
    """When a crash anchor points at a file that exists on disk, the
    deterministic skeleton must load source around the anchor line and
    expose it as evidence so the verification stage is not blocked on
    ``crash_site_source_unread`` when the (often nano-class) trace LLM
    fails to call ``read_file`` itself.
    """
    source_file = tmp_path / "vmcode.c"
    crash_line_text = "    return frame->retval;"
    source_file.write_text(
        "\n".join(
            [
                "int njs_vmcode_interpreter(void) {",
                crash_line_text,
                "}",
            ]
        ),
        encoding="utf-8",
    )
    request = TraceRequest(
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_autofill",
        candidate=CandidateLocation(
            file_path="vmcode.c", symbol="njs_vmcode_interpreter", line_start=1, line_end=3
        ),
        crash_anchors=[
            CrashAnchor(
                file_path="vmcode.c",
                line=2,
                column=12,
                symbol="njs_vmcode_interpreter",
                frame=0,
                severity="SEGV",
                raw="#0 0x0 in njs_vmcode_interpreter vmcode.c:2:12",
            )
        ],
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=False)

    with patch(
        "minisweagent.security.trace.run_agent_loop",
        AsyncMock(
            return_value={
                "trace_status": "complete",
                "trace_confidence": 0.85,
                "summary": "Skeleton-only (LLM lazy).",
            }
        ),
    ):
        result = asyncio.run(agent.run(request))

    assert result.metadata["crash_site_evidence_ok"] is True
    assert "crash_site_source_unread" not in result.missing_links
    crash_anchor_nodes = [
        node for node in result.trace_nodes if node.metadata.get("source") == "asan"
    ]
    assert crash_anchor_nodes, "expected at least one crash_anchor sink in skeleton"
    autofilled = [
        node for node in crash_anchor_nodes if node.metadata.get("crash_site_source_autofilled")
    ]
    assert autofilled, "expected the crash_anchor sink to be flagged as autofilled"
    assert crash_line_text.strip() in autofilled[0].code_context


def test_trace_subagent_skeleton_autofill_resolves_absolute_anchor_path(tmp_path):
    """ASAN frames often carry build-machine absolute paths (e.g.
    ``/home/user/project/src/foo.c``).  The autofill helper must resolve
    those by suffix-matching against the project root, so a real-world
    sanitizer stack still ends up enriched with source context."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    crash_line_text = "    int x = *p;  // crash here"
    (src_dir / "vmcode.c").write_text(
        "\n".join(
            [
                "void njs_vmcode_interpreter(int *p) {",
                crash_line_text,
                "}",
            ]
        ),
        encoding="utf-8",
    )
    absolute_build_path = "/home/builder/project_xyz/src/vmcode.c"
    request = TraceRequest(
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_abs",
        candidate=CandidateLocation(
            file_path="src/vmcode.c", symbol="njs_vmcode_interpreter", line_start=1, line_end=3
        ),
        crash_anchors=[
            CrashAnchor(
                file_path=absolute_build_path,
                line=2,
                column=12,
                symbol="njs_vmcode_interpreter",
                frame=0,
                severity="SEGV",
                raw=f"#0 0x0 in njs_vmcode_interpreter {absolute_build_path}:2:12",
            )
        ],
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=False)

    with patch(
        "minisweagent.security.trace.run_agent_loop",
        AsyncMock(return_value={"trace_status": "partial", "trace_confidence": 0.5}),
    ):
        result = asyncio.run(agent.run(request))

    autofilled = [
        node
        for node in result.trace_nodes
        if node.metadata.get("crash_site_source_autofilled")
    ]
    assert autofilled, "absolute crash-site path should resolve via suffix match"
    assert crash_line_text.strip() in autofilled[0].code_context
    assert autofilled[0].metadata.get("crash_site_resolved_path") == "src/vmcode.c"


def test_trace_subagent_accepts_when_llm_records_literal_crash_site_source(tmp_path):
    """If the LLM adds a trace node whose `code_context` includes the actual
    source line at the crash site, the crash-site cap is lifted."""
    source_file = tmp_path / "vmcode.c"
    crash_line_text = "    return frame->retval;"
    source_file.write_text(
        "\n".join(
            [
                "int njs_vmcode_interpreter(void) {",
                crash_line_text,
                "}",
            ]
        ),
        encoding="utf-8",
    )
    request = TraceRequest(
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_uaf2",
        candidate=CandidateLocation(
            file_path="vmcode.c", symbol="njs_vmcode_interpreter", line_start=1, line_end=3
        ),
        crash_anchors=[
            CrashAnchor(
                file_path="vmcode.c",
                line=2,
                column=12,
                symbol="njs_vmcode_interpreter",
                frame=0,
                severity="SEGV",
                raw="#0 0x0 in njs_vmcode_interpreter vmcode.c:2:12",
            )
        ],
    )
    agent = TraceSubagent(model_name="fake-model", joern_enabled=False)

    async def fake_loop(*, tools, **_kwargs):
        # Locate the add_trace_node tool and record a node carrying the literal
        # crash-site source line as code_context.
        for schema, handler in tools:
            if schema.get("function", {}).get("name") == "add_trace_node":
                await handler(
                    file_path="vmcode.c",
                    line_start=2,
                    line_end=2,
                    kind="sink",
                    code_context=crash_line_text.strip(),
                    summary="UAF dereference at retval",
                    symbol="njs_vmcode_interpreter",
                )
                break
        return {
            "trace_status": "partial",
            "trace_confidence": 0.6,
            "summary": "Inspected the crash-site dereference.",
        }

    with patch("minisweagent.security.trace.run_agent_loop", AsyncMock(side_effect=fake_loop)):
        result = asyncio.run(agent.run(request))

    assert result.metadata["crash_site_evidence_ok"] is True
    assert "crash_site_source_unread" not in result.missing_links


def test_build_trace_message_includes_crash_anchor_block():
    """B7: crash anchors must appear in the LLM trace message verbatim."""
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=5)
    request = TraceRequest(
        project_root="/tmp",
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_msg",
        candidate=candidate,
        crash_anchors=[
            CrashAnchor(file_path="vm.c", line=42, column=7, symbol="handle_request", frame=0, severity="heap-buffer-overflow"),
        ],
    )
    msg = _build_trace_message(request, skeleton_nodes=[], trace_subjects=[])

    assert "Crash-site anchors" in msg
    assert "vm.c:42" in msg
    assert "handle_request" in msg
    # The mandatory-add-trace-node reminder is part of the message.
    assert "add_trace_node" in msg
    # Crash-site evidence requirement must be advertised.
    assert "MANDATORY crash-site evidence" in msg
    assert "code_context" in msg
    # Without explicit degraded-Joern capabilities the banner must NOT appear,
    # otherwise the prompt grows for every candidate even when Joern is healthy.
    assert "DEGRADED ANALYSIS NOTICE" not in msg


def test_build_trace_message_emits_degraded_banner_when_dataflow_unavailable():
    """When Joern's dataflow overlays are off (e.g. mruby ReachingDef bug) the
    trace prompt must steer the LLM to MVS / tree-sitter helpers instead of
    letting it burn budget on dataflow_slice / trace_taint_flow which will
    return ``dataflow_unavailable`` immediately.
    """
    candidate = CandidateLocation(file_path="class.c", symbol="prepare_singleton_class", line_start=1, line_end=5)
    request = TraceRequest(
        project_root="/src/mruby",
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_deg",
        candidate=candidate,
    )

    capabilities = {
        "available": True,
        "structural_ok": True,
        "dataflow_ok": False,
        "load_mode": "structural_only",
        "terminal": False,
        "summary_error": "joern default overlays failed during CPG creation",
    }

    msg = _build_trace_message(
        request,
        skeleton_nodes=[],
        trace_subjects=[],
        joern_capabilities=capabilities,
    )

    assert "DEGRADED ANALYSIS NOTICE" in msg
    # Tools that will return dataflow_unavailable must be explicitly mentioned
    # so the LLM stops calling them.
    assert "dataflow_slice" in msg
    assert "trace_taint_flow" in msg
    # The MVS-backed and tree-sitter alternatives must be promoted.
    assert "trace_execution_flow" in msg
    assert "kg_query" in msg
    assert "find_definition" in msg
    assert "read_enclosing_symbol" in msg
    assert "trace_condition_guards" in msg
    # Honest partial-trace guidance must replace speculative chain-padding.
    assert "trace_status='partial'" in msg
    assert "missing_links" in msg


def test_build_trace_message_marks_joern_fully_offline_when_terminal():
    candidate = CandidateLocation(file_path="vm.c", symbol="handle_request", line_start=1, line_end=5)
    request = TraceRequest(
        project_root="/tmp",
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        candidate_id="cand_off",
        candidate=candidate,
    )

    msg = _build_trace_message(
        request,
        skeleton_nodes=[],
        trace_subjects=[],
        joern_capabilities={
            "available": False,
            "structural_ok": False,
            "dataflow_ok": False,
            "load_mode": "",
            "terminal": True,
            "summary_error": "joern indexed CPG is structurally empty",
        },
    )

    assert "Joern is fully unavailable" in msg
    assert "do NOT call dataflow_slice" in msg
    assert "find_reachable_sinks" in msg
