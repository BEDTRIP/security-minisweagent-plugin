"""Tests for make_session_tools, focusing on the resolve_intent tool."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from minisweagent.security.agent_tools.session_tools import make_session_tools
from minisweagent.security.intent import TaskIntentResolver
from minisweagent.security.models import IndexStatus, InvestigationSession


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_tools(*, resolver=None, task=""):
    session = InvestigationSession()
    return make_session_tools(
        session=session,
        last_run_result=None,
        intent_resolver=resolver,
        task=task,
    )


def _tool_names(tools):
    return [schema["function"]["name"] for schema, _ in tools]


def _handler(tools, name):
    for schema, handler in tools:
        if schema["function"]["name"] == name:
            return handler
    return None


# ---------------------------------------------------------------------------
# Presence / absence of resolve_intent
# ---------------------------------------------------------------------------

def test_resolve_intent_absent_when_no_resolver():
    tools = _build_tools()
    assert "resolve_intent" not in _tool_names(tools)


def test_resolve_intent_present_when_resolver_provided():
    tools = _build_tools(resolver=TaskIntentResolver(), task="check sql injection")
    assert "resolve_intent" in _tool_names(tools)


def test_resolve_intent_present_without_task_when_resolver_provided():
    """Resolver alone is sufficient to register the tool; empty task is handled at call time."""
    tools = _build_tools(resolver=TaskIntentResolver())
    assert "resolve_intent" in _tool_names(tools)


# ---------------------------------------------------------------------------
# Core field resolution
# ---------------------------------------------------------------------------

def test_resolve_intent_sqli_family():
    tools = _build_tools(resolver=TaskIntentResolver(), task="check sqli in auth")
    handler = _handler(tools, "resolve_intent")
    result = json.loads(asyncio.run(handler()))
    assert result["vulnerability_family"] == "sqli"
    assert "CWE-89" in result["cwe_ids"]
    assert result["max_iterations"] == 3


def test_resolve_intent_xss_family():
    tools = _build_tools(resolver=TaskIntentResolver(), task="find xss in templates")
    handler = _handler(tools, "resolve_intent")
    result = json.loads(asyncio.run(handler()))
    assert result["vulnerability_family"] == "xss"
    assert "CWE-79" in result["cwe_ids"]
    assert "semgrep" in result["enabled_sast_tools"]


def test_resolve_intent_dependency_cve_family():
    tools = _build_tools(resolver=TaskIntentResolver(), task="check CVE-2023-1234 in dependencies")
    handler = _handler(tools, "resolve_intent")
    result = json.loads(asyncio.run(handler()))
    assert result["vulnerability_family"] == "dependency_cve"
    assert "CVE-2023-1234" in result["cve_ids"]


def test_resolve_intent_native_cve_family():
    tools = _build_tools(
        resolver=TaskIntentResolver(),
        task="check CVE-2022-32414 AddressSanitizer SEGV in src/njs_vmcode.c",
    )
    handler = _handler(tools, "resolve_intent")
    result = json.loads(asyncio.run(handler()))
    assert result["vulnerability_family"] == "native_cve"
    assert result["enabled_sast_tools"] == []


def test_resolve_intent_returns_metadata_with_original_task():
    task = "scan for command injection"
    tools = _build_tools(resolver=TaskIntentResolver(), task=task)
    handler = _handler(tools, "resolve_intent")
    result = json.loads(asyncio.run(handler()))
    assert result["metadata"]["original_task"] == task


# ---------------------------------------------------------------------------
# Fallback to default task when task_text is empty
# ---------------------------------------------------------------------------

def test_resolve_intent_uses_default_task_when_arg_empty():
    tools = _build_tools(resolver=TaskIntentResolver(), task="find sqli")
    handler = _handler(tools, "resolve_intent")
    # Call with no argument — should use the default "find sqli"
    result = json.loads(asyncio.run(handler()))
    assert result["vulnerability_family"] == "sqli"


def test_resolve_intent_explicit_task_overrides_default():
    tools = _build_tools(resolver=TaskIntentResolver(), task="find sqli")
    handler = _handler(tools, "resolve_intent")
    # Explicitly pass an XSS task — should override the default
    result = json.loads(asyncio.run(handler(task_text="check xss in output")))
    assert result["vulnerability_family"] == "xss"


# ---------------------------------------------------------------------------
# Error cases
# ---------------------------------------------------------------------------

def test_resolve_intent_error_when_both_tasks_empty():
    tools = _build_tools(resolver=TaskIntentResolver(), task="")
    handler = _handler(tools, "resolve_intent")
    result = json.loads(asyncio.run(handler()))
    assert "error" in result


def test_resolve_intent_no_state_mutation():
    """resolve_intent must not alter the session state."""
    session = InvestigationSession()
    original_ids = list(session.known_candidate_ids)
    tools = make_session_tools(
        session=session,
        last_run_result=None,
        intent_resolver=TaskIntentResolver(),
        task="find xss",
    )
    handler = _handler(tools, "resolve_intent")
    asyncio.run(handler())
    assert session.known_candidate_ids == original_ids


# ---------------------------------------------------------------------------
# Baseline tools always present
# ---------------------------------------------------------------------------

def test_baseline_tools_always_present():
    tools = _build_tools()
    names = _tool_names(tools)
    assert "get_session_state" in names
    assert "get_last_run_result" in names


def test_ensure_index_surfaces_joern_counts_and_language():
    session = InvestigationSession()

    class StubCoordinator:
        def ensure_index(self, project_root, *, force=False):
            assert project_root == Path("/repo")
            assert force is True
            return IndexStatus(
                exists=True,
                created=False,
                updated=True,
                backend="mvs",
                indexed_files=10,
                stale_files=0,
                metadata={
                    "mvs_active": True,
                    "joern_active": False,
                    "joern_status": "degraded",
                    "joern_health_phase": "empty_graph",
                    "joern_file_count": 0,
                    "joern_method_count": 0,
                    "joern_call_count": 0,
                    "joern_language": "JSSRC",
                    "joern_requested_language": "c",
                    "joern_structural_ok": False,
                    "joern_dataflow_ok": False,
                    "joern_load_mode": "",
                },
            )

    tools = make_session_tools(
        session=session,
        last_run_result=None,
        coordinator=StubCoordinator(),
        project_root=Path("/repo"),
    )
    handler = _handler(tools, "ensure_index")

    result = json.loads(asyncio.run(handler(force=True)))

    assert result["mvs_active"] is True
    assert result["joern_active"] is False
    assert result["joern_status"] == "degraded"
    assert result["joern_health_phase"] == "empty_graph"
    assert result["joern_file_count"] == 0
    assert result["joern_method_count"] == 0
    assert result["joern_call_count"] == 0
    assert result["joern_language"] == "JSSRC"
    assert result["joern_requested_language"] == "c"
    assert result["joern_structural_ok"] is False
    assert result["joern_dataflow_ok"] is False
    assert result["joern_load_mode"] == ""
