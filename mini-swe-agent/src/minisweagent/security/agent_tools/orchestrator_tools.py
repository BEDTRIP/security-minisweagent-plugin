"""Tool definitions for the LLM-driven SecurityOrchestrator.

The LLM uses these tools to launch subagents, update candidate states,
and ultimately build the final security report.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from minisweagent.security.llm_loop import ToolDef, make_finish_schema
from minisweagent.security.models import (
    CandidateHistoryEvent,
    CandidateState,
    RunRequest,
    TraceRequest,
)

if TYPE_CHECKING:
    from minisweagent.security.retrieval import RetrievalSubagent
    from minisweagent.security.trace import TraceSubagent
    from minisweagent.security.verification import VerificationSubagent

ORCHESTRATOR_FINISH_SCHEMA = make_finish_schema(
    description=(
        "Signal that the orchestration cycle is complete and trigger final report assembly. "
        "Call this when no further useful work can be done."
    ),
    properties={
        "stop_reason": {
            "type": "string",
            "description": "Brief explanation of why the cycle is stopping.",
        },
    },
    required=["stop_reason"],
)

_AUTHORITATIVE_VERDICTS = {"confirmed", "rejected", "need_more_context"}
_NON_AUTHORITATIVE_STATUSES = {"pending", "pending_recheck"}


def make_orchestrator_tools(
    *,
    request: RunRequest,
    candidate_states: dict[str, CandidateState],
    retrieval_subagent: RetrievalSubagent,
    trace_subagent: TraceSubagent,
    verification_subagent: VerificationSubagent,
    counters: dict[str, int],
    orchestrator: Any,
) -> list[ToolDef]:
    """Build tool definitions for the SecurityOrchestrator LLM loop.

    ``candidate_states`` is mutable; tool handlers modify it in place.
    ``counters`` tracks iteration counts.
    ``orchestrator`` is the SecurityOrchestrator instance (for helper methods).
    """

    async def view_candidate_states() -> str:
        """View a compact summary of all current candidate states."""
        if not candidate_states:
            return json.dumps({"message": "No candidates yet."})
        summary = {
            cid: {
                "status": state.status,
                "confidence": round(state.current_confidence, 3),
                "file": state.candidate.file_path,
                "symbol": state.candidate.symbol,
                "has_trace": state.trace_result is not None,
                "trace_status": state.trace_result.trace_status if state.trace_result else None,
                "has_verification": state.last_verification_result is not None,
                "retrieval_iters": state.retrieval_iterations,
                "trace_iters": state.trace_iterations,
                "verification_iters": state.verification_iterations,
            }
            for cid, state in candidate_states.items()
        }
        return json.dumps({"candidate_count": len(candidate_states), "candidates": summary})

    async def view_candidate_artifacts(candidate_id: str) -> str:
        """View detailed artifact references for a specific candidate.

        Args:
            candidate_id: The candidate ID to inspect.
        """
        state = candidate_states.get(candidate_id)
        if not state:
            return json.dumps({"error": f"Candidate {candidate_id!r} not found."})
        refs = state.artifact_refs
        return json.dumps(
            {
                "candidate_id": candidate_id,
                "alert_refs": refs.alert_refs,
                "rag_hit_refs": refs.rag_hit_refs,
                "trace_refs": refs.trace_refs,
                "history": [
                    {"iteration": e.iteration, "stage": e.stage, "event": e.event, "reason": e.reason[:80]}
                    for e in state.history[-5:]
                ],
            }
        )

    async def launch_retrieval(
        scope: str = "all",
        extra_queries: list[str] | None = None,
        alerts_scope: str = "new",
    ) -> str:
        """Run the retrieval subagent to find suspicious locations.

        Args:
            scope: Retrieval scope: all | focused. Controls breadth.
            extra_queries: Additional targeted queries to run.
            alerts_scope: new = start fresh; carry_over = include previous alerts.
        """
        counters["iteration"] += 1
        iteration = counters["iteration"]

        previous_alerts = orchestrator._pending_alerts(candidate_states) if alerts_scope == "carry_over" else []
        followup_constraints = (extra_queries or []) + orchestrator._fallback_followup_queries(candidate_states)

        retrieval_result = await retrieval_subagent.run(
            task=request.task,
            intent=request.intent,
            project_root=Path(request.project_root),
            candidate_summary=orchestrator._candidate_summary(candidate_states),
            previous_alerts=previous_alerts,
            followup_constraints=followup_constraints,
            crash_anchors=list(request.crash_anchors),
        )
        orchestrator._apply_retrieval_result(candidate_states, retrieval_result, iteration)
        _merge_backend_degradations(
            request.metadata.setdefault("backend_degradations", []),
            retrieval_result.metadata.get("backend_degradations", []),
        )
        counters["retrieval"] += 1

        return json.dumps(
            {
                "new_alerts": len(retrieval_result.alerts),
                "new_rag_hits": len(retrieval_result.rag_hits),
                "new_candidates": len(retrieval_result.correlated_candidates),
                "coverage_gaps": retrieval_result.coverage_gaps,
                "top_files": [c.file_path for c in retrieval_result.top_locations[:5]],
                "backend_degradations": retrieval_result.metadata.get("backend_degradations", [])[:5],
            }
        )

    async def launch_trace(candidate_id: str, scope: str = "candidate_neighborhood") -> str:
        """Run the trace subagent for a specific candidate.

        Args:
            candidate_id: ID of the candidate to trace.
            scope: Trace scope hint (candidate_neighborhood | inter_procedural).
        """
        state = candidate_states.get(candidate_id)
        if not state:
            return json.dumps({"error": f"Candidate {candidate_id!r} not found."})

        counters["iteration"] = max(counters["iteration"], 1)
        iteration = counters["iteration"]
        effective_scope = (
            "inter_procedural"
            if orchestrator.should_use_interprocedural_trace(
                candidate_id,
                candidate_states,
                requested_scope=scope,
            )
            else "candidate_neighborhood"
            if scope == "inter_procedural"
            else scope
        )

        trace_result = await trace_subagent.run(
            TraceRequest(
                project_root=request.project_root,
                task=request.task,
                intent=request.intent,
                candidate_id=candidate_id,
                candidate=state.candidate,
                candidate_alerts=state.alerts,
                candidate_rag_hits=state.rag_hits,
                candidate_evidence_refs=state.evidence_refs,
                crash_anchors=list(request.crash_anchors),
                trace_scope=effective_scope,
                previous_trace=state.trace_result,
            )
        )
        state.trace_result = trace_result
        state.trace_confidence = trace_result.trace_confidence
        state.trace_missing_links = trace_result.missing_links
        state.trace_iterations += 1
        state.artifact_refs = trace_result.artifact_refs
        if trace_result.refined_candidate is not None:
            state.candidate = trace_result.refined_candidate
        state.history.append(
            CandidateHistoryEvent(
                iteration=iteration,
                stage="trace",
                event=trace_result.trace_status,
                reason=", ".join(trace_result.missing_links) or "Trace reconstructed.",
            )
        )
        _merge_backend_degradations(
            request.metadata.setdefault("backend_degradations", []),
            trace_result.metadata.get("backend_degradations", []),
        )
        counters["trace"] += 1

        return json.dumps(
            {
                "candidate_id": candidate_id,
                "trace_status": trace_result.trace_status,
                "trace_confidence": round(trace_result.trace_confidence, 3),
                "source_nodes": len(trace_result.source_nodes),
                "sink_nodes": len(trace_result.sink_nodes),
                "protection_nodes": len(trace_result.protection_nodes),
                "missing_links": trace_result.missing_links,
                "scope_used": effective_scope,
                "backend_degradations": trace_result.metadata.get("backend_degradations", [])[:5],
            }
        )

    async def launch_verification(candidate_id: str) -> str:
        """Run the verification subagent for a specific candidate.

        Args:
            candidate_id: ID of the candidate to verify.
        """
        state = candidate_states.get(candidate_id)
        if not state:
            return json.dumps({"error": f"Candidate {candidate_id!r} not found."})

        counters["iteration"] = max(counters["iteration"], 1)
        iteration = counters["iteration"]

        verification_result = await verification_subagent.run(
            candidate_id=candidate_id,
            candidate=state.candidate,
            trace_result=state.trace_result,
            related_alerts=state.alerts,
            related_rag_hits=state.rag_hits,
            task=request.task,
            intent=request.intent,
        )
        state.last_verification_result = verification_result
        state.status = verification_result.status
        state.current_confidence = verification_result.confidence
        state.followup_queries = verification_result.followup_queries
        state.additional_alert_requests = verification_result.additional_alert_requests
        state.recommended_fix_patterns = verification_result.recommended_fix_patterns
        state.explanation = verification_result.explanation
        state.verification_iterations += 1
        state.history.append(
            CandidateHistoryEvent(
                iteration=iteration,
                stage="verification",
                event=verification_result.status,
                reason=verification_result.explanation,
            )
        )
        counters["verification"] += 1

        return json.dumps(
            {
                "candidate_id": candidate_id,
                "status": verification_result.status,
                "confidence": round(verification_result.confidence, 3),
                "explanation": verification_result.explanation[:200],
                "followup_queries": verification_result.followup_queries[:3],
            }
        )

    async def apply_candidate_updates(updates: list[dict]) -> str:
        """Apply structured status or confidence updates to candidates.

        Args:
            updates: List of update dicts, each with candidate_id and optional
                     status, current_confidence, explanation, superseded_by fields.
        """
        applied = []
        errors = []
        for update in updates:
            cid = update.get("candidate_id", "")
            state = candidate_states.get(cid)
            if not state:
                errors.append(f"Unknown candidate: {cid!r}")
                continue
            if "status" in update:
                new_status = update["status"]
                if new_status in _AUTHORITATIVE_VERDICTS:
                    errors.append(
                        f"Cannot set authoritative verdict {new_status!r} via apply_candidate_updates; "
                        "use launch_verification instead."
                    )
                    continue
                if new_status not in _NON_AUTHORITATIVE_STATUSES | {"superseded"}:
                    errors.append(f"Unsupported candidate status: {new_status!r}")
                    continue
                state.status = new_status
            if "current_confidence" in update:
                state.current_confidence = float(update["current_confidence"])
            if "explanation" in update:
                state.explanation = update["explanation"]
            if "superseded_by" in update:
                state.superseded_by = update["superseded_by"]
                state.status = "superseded"
            applied.append(cid)
        return json.dumps({"applied": applied, "errors": errors})

    async def build_final_report() -> str:
        """Assemble and return the final investigation report summary."""
        report = orchestrator._build_final_report(request, candidate_states)
        confirmed = sum(1 for s in candidate_states.values() if s.status == "confirmed")
        rejected = sum(1 for s in candidate_states.values() if s.status == "rejected")
        unresolved = sum(1 for s in candidate_states.values() if s.status == "need_more_context")
        return json.dumps(
            {
                "message": "Final report assembled.",
                "confirmed": confirmed,
                "rejected": rejected,
                "need_more_context": unresolved,
                "total": len(candidate_states),
                "top_suspicious": [c.file_path for c in report.suspicious_locations[:5]],
                "backend_degradation_count": int(report.metadata.get("backend_degradation_count", 0) or 0),
                "backend_degradation_summaries": report.metadata.get("backend_degradation_summaries", [])[:5],
            }
        )

    schemas: list[dict] = [
        {
            "type": "function",
            "function": {
                "name": "view_candidate_states",
                "description": "View a compact summary of all current candidate states and their statuses.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "view_candidate_artifacts",
                "description": "View detailed artifact references and history for a specific candidate.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "candidate_id": {"type": "string", "description": "The candidate ID."},
                    },
                    "required": ["candidate_id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "launch_retrieval",
                "description": (
                    "Run the retrieval subagent to find new suspicious locations. "
                    "Use at the start of a fresh_scan or when more evidence is needed."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "scope": {
                            "type": "string",
                            "enum": ["all", "focused"],
                            "description": "all = broad scan; focused = targeted.",
                        },
                        "extra_queries": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Additional search queries to include.",
                        },
                        "alerts_scope": {
                            "type": "string",
                            "enum": ["new", "carry_over"],
                            "description": "Whether to carry over previous alerts.",
                        },
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "launch_trace",
                "description": "Run the trace subagent to reconstruct the data-flow path for a candidate.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "candidate_id": {"type": "string"},
                        "scope": {
                            "type": "string",
                            "enum": ["candidate_neighborhood", "inter_procedural"],
                        },
                    },
                    "required": ["candidate_id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "launch_verification",
                "description": "Run the verification subagent to confirm, reject, or defer a candidate.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "candidate_id": {"type": "string"},
                    },
                    "required": ["candidate_id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "apply_candidate_updates",
                "description": "Apply non-authoritative candidate updates like pending_recheck, superseded, confidence, or explanation.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "updates": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "candidate_id": {"type": "string"},
                                    "status": {
                                        "type": "string",
                                        "enum": ["pending", "pending_recheck", "superseded"],
                                    },
                                    "current_confidence": {"type": "number"},
                                    "explanation": {"type": "string"},
                                    "superseded_by": {"type": "string"},
                                },
                                "required": ["candidate_id"],
                            },
                        },
                    },
                    "required": ["updates"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "build_final_report",
                "description": (
                    "Assemble the final security report from the current candidate states. "
                    "Call this before _finish."
                ),
                "parameters": {"type": "object", "properties": {}},
            },
        },
    ]

    handlers: dict[str, Callable] = {
        "view_candidate_states": view_candidate_states,
        "view_candidate_artifacts": view_candidate_artifacts,
        "launch_retrieval": launch_retrieval,
        "launch_trace": launch_trace,
        "launch_verification": launch_verification,
        "apply_candidate_updates": apply_candidate_updates,
        "build_final_report": build_final_report,
    }

    return [(s, handlers[s["function"]["name"]]) for s in schemas]


def _merge_backend_degradations(existing: list[dict[str, Any]], new_items: list[dict[str, Any]]) -> None:
    seen = {
        (
            str(item.get("backend", "")),
            str(item.get("operation", "")),
            str(item.get("status", "")),
            str(item.get("error", "")),
        )
        for item in existing
    }
    for item in new_items:
        key = (
            str(item.get("backend", "")),
            str(item.get("operation", "")),
            str(item.get("status", "")),
            str(item.get("error", "")),
        )
        if key in seen:
            continue
        existing.append(dict(item))
        seen.add(key)
