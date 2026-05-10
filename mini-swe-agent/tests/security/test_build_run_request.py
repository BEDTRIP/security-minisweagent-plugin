"""Tests for the build_run_request session tool."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from minisweagent.security.agent_tools.session_tools import make_session_tools
from minisweagent.security.intent import TaskIntentResolver
from minisweagent.security.models import (
    CandidateLocation,
    FinalSecurityReport,
    IndexStatus,
    InvestigationSession,
    RunRequest,
    RunResult,
    TaskIntent,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_intent(**kwargs) -> TaskIntent:
    defaults = dict(
        vulnerability_family="sqli",
        cwe_ids=["CWE-89"],
        max_iterations=3,
    )
    defaults.update(kwargs)
    return TaskIntent(**defaults)


def _make_index_status(**kwargs) -> IndexStatus:
    defaults = dict(exists=True, backend="mvs", indexed_files=10)
    defaults.update(kwargs)
    return IndexStatus(**defaults)


def _make_run_result(run_id: str = "run_001", run_mode: str = "fresh_scan") -> RunResult:
    intent = _make_intent()
    index_status = _make_index_status()
    report = FinalSecurityReport(task="test", intent=intent, index_status=index_status)
    return RunResult(run_id=run_id, run_mode=run_mode, final_report=report)


def _make_session(
    *,
    known_ids: list[str] | None = None,
    last_run: RunResult | None = None,
) -> InvestigationSession:
    session = InvestigationSession()
    if known_ids is not None:
        session.known_candidate_ids = known_ids
    if last_run is not None:
        session.last_run_result = last_run
    return session


def _build_tools(
    *,
    session: InvestigationSession | None = None,
    last_run_result: RunResult | None = None,
    intent: TaskIntent | None = None,
    index_status: IndexStatus | None = None,
    project_root: Path | None = None,
    task: str = "scan for sqli",
):
    return make_session_tools(
        session=session or _make_session(),
        last_run_result=last_run_result,
        task=task,
        intent=intent,
        index_status=index_status,
        project_root=project_root or Path("/repo"),
    )


def _handler(tools, name):
    for schema, handler in tools:
        if schema["function"]["name"] == name:
            return handler
    return None


def _call(handler, **kwargs) -> dict:
    raw = asyncio.run(handler(**kwargs))
    return json.loads(raw)


# ---------------------------------------------------------------------------
# Tool presence
# ---------------------------------------------------------------------------

def test_build_run_request_always_present():
    tools = _build_tools()
    names = [s["function"]["name"] for s, _ in tools]
    assert "build_run_request" in names


def test_build_run_request_present_without_optional_params():
    """build_run_request must be registered even when intent/index_status are None."""
    tools = make_session_tools(
        session=InvestigationSession(),
        last_run_result=None,
    )
    names = [s["function"]["name"] for s, _ in tools]
    assert "build_run_request" in names


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def test_invalid_run_mode_returns_error():
    tools = _build_tools()
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="turbo_scan", candidate_scope="all")
    assert "error" in result
    assert "run_mode" in result["error"]


def test_invalid_candidate_scope_returns_error():
    tools = _build_tools()
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="fresh_scan", candidate_scope="partial")
    assert "error" in result
    assert "candidate_scope" in result["error"]


# ---------------------------------------------------------------------------
# No previous run → forced fresh_scan
# ---------------------------------------------------------------------------

def test_no_previous_run_forces_fresh_scan():
    """Without a previous run the tool must override any other run_mode."""
    session = _make_session()
    tools = _build_tools(session=session)
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="focused_recheck", candidate_scope="seed_only")
    req = result["request"]
    assert req["run_mode"] == "fresh_scan"
    assert req["candidate_scope"] == "all"
    assert req["seed_candidates"] == []
    assert any("No previous run" in w for w in result["warnings"])


def test_no_previous_run_clears_seeds_and_scope():
    session = _make_session(known_ids=["c1", "c2"])
    tools = _build_tools(session=session)
    h = _handler(tools, "build_run_request")
    result = _call(
        h,
        run_mode="expand_scope",
        candidate_scope="confirmed_only",
        seed_candidate_ids=["c1"],
    )
    req = result["request"]
    assert req["run_mode"] == "fresh_scan"
    assert req["seed_candidates"] == []
    assert req["candidate_scope"] == "all"


# ---------------------------------------------------------------------------
# fresh_scan always clears seeds
# ---------------------------------------------------------------------------

def test_fresh_scan_clears_seeds():
    last_run = _make_run_result()
    session = _make_session(known_ids=["c1", "c2"], last_run=last_run)
    tools = _build_tools(session=session, last_run_result=last_run)
    h = _handler(tools, "build_run_request")
    result = _call(
        h,
        run_mode="fresh_scan",
        candidate_scope="seed_only",
        seed_candidate_ids=["c1", "c2"],
    )
    req = result["request"]
    assert req["seed_candidates"] == []
    assert req["candidate_scope"] == "all"
    warnings = result["warnings"]
    assert any("fresh_scan" in w for w in warnings)


# ---------------------------------------------------------------------------
# Seed normalization
# ---------------------------------------------------------------------------

def test_unknown_seed_ids_are_removed():
    last_run = _make_run_result()
    session = _make_session(known_ids=["c1", "c2"], last_run=last_run)
    tools = _build_tools(session=session, last_run_result=last_run)
    h = _handler(tools, "build_run_request")
    result = _call(
        h,
        run_mode="focused_recheck",
        candidate_scope="seed_only",
        seed_candidate_ids=["c1", "unknown_999"],
    )
    req = result["request"]
    assert req["seed_candidates"] == ["c1"]
    assert any("unknown_999" in w for w in result["warnings"])


def test_duplicate_seed_ids_are_deduplicated():
    last_run = _make_run_result()
    session = _make_session(known_ids=["c1", "c2", "c3"], last_run=last_run)
    tools = _build_tools(session=session, last_run_result=last_run)
    h = _handler(tools, "build_run_request")
    result = _call(
        h,
        run_mode="focused_recheck",
        candidate_scope="seed_only",
        seed_candidate_ids=["c1", "c2", "c1", "c3", "c2"],
    )
    req = result["request"]
    assert req["seed_candidates"] == ["c1", "c2", "c3"]


def test_seed_order_is_preserved():
    last_run = _make_run_result()
    session = _make_session(known_ids=["c1", "c2", "c3"], last_run=last_run)
    tools = _build_tools(session=session, last_run_result=last_run)
    h = _handler(tools, "build_run_request")
    result = _call(
        h,
        run_mode="focused_recheck",
        candidate_scope="seed_only",
        seed_candidate_ids=["c3", "c1"],
    )
    assert result["request"]["seed_candidates"] == ["c3", "c1"]


# ---------------------------------------------------------------------------
# max_iterations from intent
# ---------------------------------------------------------------------------

def test_max_iterations_comes_from_intent():
    last_run = _make_run_result()
    session = _make_session(known_ids=["c1"], last_run=last_run)
    intent = _make_intent(max_iterations=5)
    tools = _build_tools(session=session, last_run_result=last_run, intent=intent)
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="focused_recheck", candidate_scope="seed_only")
    assert result["request"]["max_iterations"] == 5


def test_max_iterations_defaults_to_2_without_intent():
    last_run = _make_run_result()
    session = _make_session(known_ids=["c1"], last_run=last_run)
    tools = _build_tools(session=session, last_run_result=last_run, intent=None)
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="focused_recheck", candidate_scope="seed_only")
    assert result["request"]["max_iterations"] == 2


# ---------------------------------------------------------------------------
# index_status in metadata
# ---------------------------------------------------------------------------

def test_index_status_injected_into_metadata():
    last_run = _make_run_result()
    session = _make_session(last_run=last_run)
    index_status = _make_index_status(backend="mvs", indexed_files=42)
    tools = _build_tools(session=session, last_run_result=last_run, index_status=index_status)
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="fresh_scan", candidate_scope="all")
    meta = result["request"]["metadata"]
    assert meta["index_status"]["backend"] == "mvs"
    assert meta["index_status"]["indexed_files"] == 42


def test_index_status_empty_when_none():
    last_run = _make_run_result()
    session = _make_session(last_run=last_run)
    tools = _build_tools(session=session, last_run_result=last_run, index_status=None)
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="fresh_scan", candidate_scope="all")
    assert result["request"]["metadata"]["index_status"] == {}


# ---------------------------------------------------------------------------
# previous_run_context
# ---------------------------------------------------------------------------

def test_previous_run_context_includes_run_id():
    last_run = _make_run_result(run_id="run_42")
    session = _make_session(last_run=last_run)
    tools = _build_tools(session=session, last_run_result=last_run)
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="focused_recheck", candidate_scope="seed_only")
    ctx = result["request"]["previous_run_context"]
    assert ctx["run_id"] == "run_42"


def test_previous_run_context_is_none_without_prior_run():
    tools = _build_tools()
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="fresh_scan", candidate_scope="all")
    assert result["request"]["previous_run_context"] is None


# ---------------------------------------------------------------------------
# Reasoning passthrough
# ---------------------------------------------------------------------------

def test_reasoning_included_in_output():
    tools = _build_tools()
    h = _handler(tools, "build_run_request")
    result = _call(
        h,
        run_mode="fresh_scan",
        candidate_scope="all",
        reasoning="No previous run, starting fresh.",
    )
    assert result["reasoning"] == "No previous run, starting fresh."


# ---------------------------------------------------------------------------
# Normalized flag
# ---------------------------------------------------------------------------

def test_normalized_flag_is_true_on_success():
    tools = _build_tools()
    h = _handler(tools, "build_run_request")
    result = _call(h, run_mode="fresh_scan", candidate_scope="all")
    assert result["normalized"] is True


# ---------------------------------------------------------------------------
# Payload → real RunRequest round-trip
# ---------------------------------------------------------------------------

def test_payload_can_be_converted_to_run_request():
    """The payload must contain all fields required to instantiate RunRequest."""
    last_run = _make_run_result()
    session = _make_session(known_ids=["c1"], last_run=last_run)
    intent = _make_intent(max_iterations=2)
    index_status = _make_index_status()
    tools = _build_tools(
        session=session,
        last_run_result=last_run,
        intent=intent,
        index_status=index_status,
    )
    h = _handler(tools, "build_run_request")
    result = _call(
        h,
        run_mode="focused_recheck",
        candidate_scope="seed_only",
        seed_candidate_ids=["c1"],
        reasoning="recheck known candidate",
    )
    req_data = result["request"]
    run_request = RunRequest(
        run_mode=req_data["run_mode"],
        project_root=req_data["project_root"],
        task=req_data["task"],
        intent=intent,  # injected deterministically, never from payload
        seed_candidates=req_data["seed_candidates"],
        candidate_scope=req_data["candidate_scope"],
        max_iterations=req_data["max_iterations"],
        previous_run_context=req_data["previous_run_context"],
        metadata=req_data["metadata"],
    )
    assert run_request.run_mode == "focused_recheck"
    assert run_request.seed_candidates == ["c1"]
    assert run_request.candidate_scope == "seed_only"
    assert run_request.max_iterations == 2


# ---------------------------------------------------------------------------
# Correct tool enumeration
# ---------------------------------------------------------------------------

def test_baseline_tools_still_present():
    tools = _build_tools()
    names = [s["function"]["name"] for s, _ in tools]
    assert "get_session_state" in names
    assert "get_last_run_result" in names
    assert "build_run_request" in names


def test_optional_tools_absent_without_coordinator():
    tools = _build_tools()
    names = [s["function"]["name"] for s, _ in tools]
    assert "ensure_index" not in names


def test_resolve_intent_absent_without_resolver():
    tools = _build_tools()
    names = [s["function"]["name"] for s, _ in tools]
    assert "resolve_intent" not in names


def test_resolve_intent_present_with_resolver():
    session = InvestigationSession()
    tools = make_session_tools(
        session=session,
        last_run_result=None,
        intent_resolver=TaskIntentResolver(),
        task="find sqli",
    )
    names = [s["function"]["name"] for s, _ in tools]
    assert "resolve_intent" in names
