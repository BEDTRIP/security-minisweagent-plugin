import asyncio
import json
from unittest.mock import patch

from minisweagent.security.agent_tools.verification_tools import make_verification_tools
from minisweagent.security.models import (
    CandidateLocation,
    SecurityEvidence,
    TaskIntent,
    TraceEdge,
    TraceNode,
    TraceResult,
)
from minisweagent.security.verification import VerificationSubagent


def test_verification_downgrades_confirmed_when_trace_has_no_edges():
    candidate = CandidateLocation(file_path="app.py", symbol="render", line_start=10, line_end=20, confidence=0.7)
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="complete",
        trace_confidence=0.8,
        trace_nodes=[
            TraceNode(node_id="src", kind="source", file_path="app.py", symbol="render", line_start=10, summary="user input"),
            TraceNode(node_id="sink", kind="sink", file_path="app.py", symbol="render", line_start=19, summary="html sink"),
        ],
        source_nodes=[TraceNode(node_id="src", kind="source", file_path="app.py", symbol="render", line_start=10, summary="user input")],
        sink_nodes=[TraceNode(node_id="sink", kind="sink", file_path="app.py", symbol="render", line_start=19, summary="html sink")],
        trace_edges=[],
    )
    subagent = VerificationSubagent(model_name="test-model")

    with patch(
        "minisweagent.security.verification.run_agent_loop",
        return_value={
            "status": "confirmed",
            "confidence": 0.9,
            "explanation": "Looks confirmed.",
            "recommended_fix_patterns": ["Escape output."],
        },
    ):
        result = asyncio.run(
            subagent.run(
                candidate_id="cand-1",
                candidate=candidate,
                trace_result=trace,
                related_alerts=[],
                related_rag_hits=[],
                task="verify xss",
                intent=TaskIntent(vulnerability_family="xss"),
            )
        )

    assert result.status == "need_more_context"
    assert "Missing trace edge or path signal." in result.explanation
    assert result.followup_queries == ["Expand source-to-sink trace for app.py"]
    assert "Missing trace edge or path signal." in result.supporting_reasons


def test_verification_allows_native_cve_confirmed_from_crash_alignment_without_trace_edge():
    candidate = CandidateLocation(file_path="src/njs_vmcode.c", symbol="njs_vmcode_interpreter", line_start=802, line_end=802)
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="partial",
        trace_confidence=0.75,
        trace_nodes=[
            TraceNode(node_id="state", kind="unknown", file_path="src/other.c", line_start=10, summary="async state"),
        ],
        source_nodes=[],
        sink_nodes=[],
        trace_edges=[],
    )
    subagent = VerificationSubagent(model_name="test-model")

    with patch(
        "minisweagent.security.verification.run_agent_loop",
        return_value={
            "status": "confirmed",
            "confidence": 0.95,
            "explanation": "Crash report confirms the issue.",
            "recommended_fix_patterns": ["Guard invalid pointer transitions."],
        },
    ):
        result = asyncio.run(
            subagent.run(
                candidate_id="cand-1",
                candidate=candidate,
                trace_result=trace,
                related_alerts=[],
                related_rag_hits=[],
                task=(
                    "verify native cve\n"
                    "AddressSanitizer: SEGV\n"
                    "#0 0x123 in njs_vmcode_interpreter /src/njs/src/njs_vmcode.c:802:21"
                ),
                intent=TaskIntent(vulnerability_family="native_cve"),
            )
        )

    assert result.status == "confirmed"
    assert result.metadata["confirmation_requirements"]["has_crash_alignment"] is True


def test_verification_downgrades_native_cve_confirmed_without_candidate_locality():
    candidate = CandidateLocation(file_path="src/njs_vmcode.c", symbol="njs_vmcode_interpreter", line_start=802, line_end=802)
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="partial",
        trace_confidence=0.75,
        trace_nodes=[
            TraceNode(node_id="state", kind="unknown", file_path="src/other.c", line_start=10, summary="async state"),
        ],
    )
    subagent = VerificationSubagent(model_name="test-model")

    with patch(
        "minisweagent.security.verification.run_agent_loop",
        return_value={
            "status": "confirmed",
            "confidence": 0.95,
            "explanation": "Crash report confirms the issue.",
            "recommended_fix_patterns": ["Guard invalid pointer transitions."],
        },
    ):
        result = asyncio.run(
            subagent.run(
                candidate_id="cand-1",
                candidate=candidate,
                trace_result=trace,
                related_alerts=[],
                related_rag_hits=[
                    SecurityEvidence(
                        source="report",
                        kind="chunk",
                        summary="AddressSanitizer SEGV at src/other.c:42 in other_step",
                        tags=["sanitizer"],
                    )
                ],
                task="verify native cve",
                intent=TaskIntent(vulnerability_family="native_cve"),
            )
        )

    assert result.status == "need_more_context"
    assert "Crash evidence is not tied to the candidate location." in result.explanation


def test_verification_preserves_loop_stop_reason_as_need_more_context():
    candidate = CandidateLocation(file_path="app.py", symbol="render", line_start=10, line_end=20, confidence=0.7)
    subagent = VerificationSubagent(model_name="test-model")

    with patch(
        "minisweagent.security.verification.run_agent_loop",
        return_value={
            "_loop_stop_reason": "malformed_response",
            "_loop_error": "missing choices in LLM response",
            "followup_queries": ["Inspect trace edge around render"],
        },
    ):
        result = asyncio.run(
            subagent.run(
                candidate_id="cand-1",
                candidate=candidate,
                trace_result=None,
                related_alerts=[],
                related_rag_hits=[],
                task="verify xss",
                intent=TaskIntent(vulnerability_family="xss"),
            )
        )

    assert result.status == "need_more_context"
    assert result.followup_queries == ["Inspect trace edge around render"]
    assert result.metadata["llm_stop_reason"] == "malformed_response"
    assert "missing choices in LLM response" in result.explanation


def test_verification_tools_bound_trace_and_rag_views():
    candidate = CandidateLocation(file_path="app.py", symbol="render", line_start=10, line_end=20, confidence=0.7)
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="complete",
        trace_confidence=0.8,
        trace_nodes=[
            TraceNode(node_id=f"node-{idx}", kind="source", file_path="app.py", symbol="render", line_start=10 + idx, summary="s" * 400)
            for idx in range(8)
        ],
        source_nodes=[
            TraceNode(node_id=f"src-{idx}", kind="source", file_path="app.py", symbol="render", line_start=10 + idx, summary="s" * 400)
            for idx in range(8)
        ],
        sink_nodes=[
            TraceNode(node_id=f"sink-{idx}", kind="sink", file_path="app.py", symbol="render", line_start=30 + idx, summary="t" * 400)
            for idx in range(7)
        ],
        protection_nodes=[
            TraceNode(node_id=f"guard-{idx}", kind="validator", file_path="app.py", symbol="render", line_start=50 + idx, summary="u" * 400)
            for idx in range(6)
        ],
        trace_edges=[TraceEdge(source_id="src-1", target_id="sink-1", relationship="flows_to", confidence=0.9)],
    )
    rag_hits = [
        SecurityEvidence(source="rag", kind="chunk", file_path="app.py", score=0.9, summary="a" * 400, snippet="b" * 500)
        for _ in range(8)
    ]
    tools = make_verification_tools(
        hints=type("Hints", (), {
            "family_policy_summary": staticmethod(lambda family: json.dumps({"family": family})),
            "evidence_summary": staticmethod(lambda *args: json.dumps({"ok": True})),
            "get_fix_patterns": staticmethod(lambda family: ["validate inputs"]),
        })(),
        candidate_id="cand-1",
        candidate=candidate,
        candidate_state=None,
        trace_result=trace,
        related_alerts=[],
        related_rag_hits=rag_hits,
        task="verify",
        intent=TaskIntent(vulnerability_family="xss"),
    )
    handlers = {schema["function"]["name"]: fn for schema, fn in tools}

    trace_payload = json.loads(asyncio.run(handlers["view_trace"]()))
    rag_payload = json.loads(asyncio.run(handlers["view_rag_hits"]()))

    assert trace_payload["source_nodes_truncated"] is True
    assert trace_payload["sink_nodes_truncated"] is True
    assert trace_payload["protection_nodes_truncated"] is True
    assert len(trace_payload["source_nodes"]) == 5
    assert rag_payload["hits_truncated"] is True
    assert len(rag_payload["hits"]) == 6
    assert len(rag_payload["hits"][0]["snippet"]) < 260
