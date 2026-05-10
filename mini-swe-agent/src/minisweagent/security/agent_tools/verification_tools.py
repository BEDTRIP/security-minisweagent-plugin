"""Tool definitions for the LLM-driven VerificationSubagent.

The LLM uses these tools to read evidence views and policy hints before
making its final judgment via _finish.
"""

from __future__ import annotations

import json
from collections.abc import Callable

from minisweagent.security.backends.verification_backend import VerificationPolicyHints
from minisweagent.security.llm_loop import ToolDef, make_finish_schema
from minisweagent.security.models import (
    CandidateLocation,
    CandidateState,
    SecurityEvidence,
    SecurityFinding,
    TaskIntent,
    TraceNode,
    TraceResult,
)

_TRACE_NODE_LIMIT = 5
_RAG_HIT_LIMIT = 6
_SUMMARY_LIMIT = 180
_SNIPPET_LIMIT = 240

VERIFICATION_FINISH_SCHEMA = make_finish_schema(
    description=(
        "Return your verification judgment. "
        "Call this once you have reviewed all relevant evidence."
    ),
    properties={
        "status": {
            "type": "string",
            "enum": ["confirmed", "rejected", "need_more_context"],
            "description": "Your verdict for this candidate.",
        },
        "confidence": {
            "type": "number",
            "description": "Confidence in the verdict (0.0–1.0).",
        },
        "explanation": {
            "type": "string",
            "description": "Grounded explanation citing specific trace nodes or alerts.",
        },
        "followup_queries": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Targeted follow-up queries if status is need_more_context.",
        },
        "recommended_fix_patterns": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Fix patterns to recommend if status is confirmed.",
        },
        "supporting_reasons": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Bullet-point reasons supporting the verdict.",
        },
    },
    required=["status", "confidence", "explanation"],
)


def make_verification_tools(
    *,
    hints: VerificationPolicyHints,
    candidate_id: str,
    candidate: CandidateLocation,
    candidate_state: CandidateState | None,
    trace_result: TraceResult | None,
    related_alerts: list[SecurityFinding],
    related_rag_hits: list[SecurityEvidence],
    task: str,
    intent: TaskIntent,
) -> list[ToolDef]:
    """Build tool definitions and handlers for the VerificationSubagent loop."""

    async def view_candidate() -> str:
        """View the candidate location and its current investigation state."""
        info: dict = {
            "candidate_id": candidate_id,
            "file_path": candidate.file_path,
            "symbol": candidate.symbol,
            "line_start": candidate.line_start,
            "line_end": candidate.line_end,
            "confidence": candidate.confidence,
            "source_signals": candidate.source_signals,
        }
        if candidate_state:
            info["status"] = candidate_state.status
            info["current_confidence"] = candidate_state.current_confidence
        return json.dumps(info)

    async def view_trace() -> str:
        """View the full trace result for this candidate."""
        if not trace_result:
            return json.dumps({"message": "No trace result available for this candidate."})
        return json.dumps(
            {
                "trace_status": trace_result.trace_status,
                "trace_confidence": trace_result.trace_confidence,
                "source_count": len(trace_result.source_nodes),
                "sink_count": len(trace_result.sink_nodes),
                "protection_count": len(trace_result.protection_nodes),
                "edge_count": len(trace_result.trace_edges),
                "missing_links": trace_result.missing_links,
                "followup_queries": trace_result.followup_trace_queries,
                "trace_chain_count": len(trace_result.trace_nodes),
                "source_nodes": [
                    _node_preview(n) for n in trace_result.source_nodes[:_TRACE_NODE_LIMIT]
                ],
                "sink_nodes": [
                    _node_preview(n) for n in trace_result.sink_nodes[:_TRACE_NODE_LIMIT]
                ],
                "protection_nodes": [
                    _node_preview(n) for n in trace_result.protection_nodes[:_TRACE_NODE_LIMIT]
                ],
                "source_nodes_truncated": len(trace_result.source_nodes) > _TRACE_NODE_LIMIT,
                "sink_nodes_truncated": len(trace_result.sink_nodes) > _TRACE_NODE_LIMIT,
                "protection_nodes_truncated": len(trace_result.protection_nodes) > _TRACE_NODE_LIMIT,
            }
        )

    async def view_alerts() -> str:
        """View SAST alerts associated with this candidate."""
        if not related_alerts:
            return json.dumps({"message": "No SAST alerts for this candidate."})
        data = [
            {
                "tool": a.tool,
                "rule_id": a.rule_id,
                "title": a.title,
                "severity": a.severity,
                "confidence": a.confidence,
                "file": a.file_path,
                "line": a.line,
                "cwe": a.cwe,
            }
            for a in related_alerts[:10]
        ]
        return json.dumps({"count": len(related_alerts), "alerts": data})

    async def view_rag_hits() -> str:
        """View semantic retrieval hits associated with this candidate."""
        if not related_rag_hits:
            return json.dumps({"message": "No retrieval hits for this candidate."})
        data = [
            {
                "source": h.source,
                "file": h.file_path,
                "score": h.score,
                "tags": h.tags,
                "summary": _truncate_text(h.summary or "", limit=_SUMMARY_LIMIT),
                "snippet": _truncate_text(h.snippet or "", limit=_SNIPPET_LIMIT),
            }
            for h in related_rag_hits[:_RAG_HIT_LIMIT]
        ]
        return json.dumps(
            {
                "count": len(related_rag_hits),
                "hits": data,
                "hits_truncated": len(related_rag_hits) > _RAG_HIT_LIMIT,
            }
        )

    async def view_family_policy() -> str:
        """View the policy definition for the current vulnerability family."""
        return hints.family_policy_summary(intent.vulnerability_family)

    async def view_evidence_summary() -> str:
        """View a compact evidence summary including heuristic family-match check."""
        return hints.evidence_summary(
            candidate_id, candidate, trace_result, related_alerts, related_rag_hits, intent, task=task
        )

    async def get_fix_patterns() -> str:
        """Get the recommended fix patterns for the current vulnerability family."""
        patterns = hints.get_fix_patterns(intent.vulnerability_family)
        return json.dumps({"family": intent.vulnerability_family, "fix_patterns": patterns})

    schemas: list[dict] = [
        {
            "type": "function",
            "function": {
                "name": "view_candidate",
                "description": "Read the candidate location and its current state.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "view_trace",
                "description": "Read the trace result (nodes, edges, status, confidence, missing links).",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "view_alerts",
                "description": "Read SAST alerts associated with this candidate.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "view_rag_hits",
                "description": "Read semantic retrieval evidence for this candidate.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "view_family_policy",
                "description": "Read the confirmation policy for the current vulnerability family.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "view_evidence_summary",
                "description": "Read a compact evidence summary with heuristic family-match result.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_fix_patterns",
                "description": "Get the standard fix patterns for the vulnerability family.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
    ]

    handlers: dict[str, Callable] = {
        "view_candidate": view_candidate,
        "view_trace": view_trace,
        "view_alerts": view_alerts,
        "view_rag_hits": view_rag_hits,
        "view_family_policy": view_family_policy,
        "view_evidence_summary": view_evidence_summary,
        "get_fix_patterns": get_fix_patterns,
    }

    return [(s, handlers[s["function"]["name"]]) for s in schemas]


def _node_preview(node: TraceNode) -> dict:
    return {
        "id": node.node_id,
        "kind": node.kind,
        "file": node.file_path,
        "line": node.line_start,
        "summary": _truncate_text(node.summary or "", limit=_SUMMARY_LIMIT),
    }


def _truncate_text(text: str, *, limit: int) -> str:
    if len(text) <= limit:
        return text
    marker = "... [truncated]"
    if limit <= len(marker):
        return text[:limit]
    return text[: limit - len(marker)] + marker
