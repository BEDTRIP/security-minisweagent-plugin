"""LLM-driven verification agent with rule-based fallback.

The LLM examines evidence (trace, alerts, RAG hits) and makes a grounded
judgment about whether the candidate represents a real vulnerability.
Rule-based logic is preserved in VerificationPolicyHints as a fallback.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from minisweagent.security.agent_tools.verification_tools import (
    VERIFICATION_FINISH_SCHEMA,
    make_verification_tools,
)
from minisweagent.security.backends.verification_backend import VerificationPolicyHints
from minisweagent.security.llm_loop import run_agent_loop
from minisweagent.security.models import (
    CandidateLocation,
    SecurityEvidence,
    SecurityFinding,
    TaskIntent,
    TraceResult,
    VerificationResult,
)
from minisweagent.security.prompts import VERIFICATION_AGENT_PROMPT

logger = logging.getLogger("security.verification")

_VERIFICATION_NO_TOOL_CALL_FALLBACK = {"status": "need_more_context"}
_VERIFICATION_LLM_ERROR_FALLBACK = {"status": "need_more_context"}
_VERIFICATION_MAX_STEPS_FALLBACK = {"status": "need_more_context"}


class VerificationSubagent:
    """LLM-driven precision judgment agent.

    The LLM reads candidate, trace, alert, and RAG evidence through tools
    and then calls _finish with its verdict. Falls back to the original
    rule-based logic when the LLM is unavailable.
    """

    def __init__(self, *, model_name: str = "") -> None:
        self.model_name = model_name
        self.hints = VerificationPolicyHints()

    async def run(
        self,
        *,
        candidate_id: str,
        candidate: CandidateLocation,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        task: str,
        intent: TaskIntent,
    ) -> VerificationResult:
        """Run verification — LLM-driven with rule-based fallback."""
        logger.info(
            "verification: start candidate_id=%s file=%s model=%s",
            candidate_id,
            candidate.file_path,
            self.model_name or "(none → fallback)",
        )
        result = await self._llm_run(
            candidate_id=candidate_id,
            candidate=candidate,
            trace_result=trace_result,
            related_alerts=related_alerts,
            related_rag_hits=related_rag_hits,
            task=task,
            intent=intent,
        )
        if result is not None:
            logger.info(
                "verification: complete candidate_id=%s status=%s confidence=%.2f",
                candidate_id,
                result.status,
                result.confidence,
            )
            return result
        logger.info("LLM verification unavailable; using rule-based fallback")
        result = self._fallback_run(
            candidate_id=candidate_id,
            candidate=candidate,
            trace_result=trace_result,
            related_alerts=related_alerts,
            related_rag_hits=related_rag_hits,
            task=task,
            intent=intent,
        )
        logger.info(
            "verification: complete (rules) candidate_id=%s status=%s confidence=%.2f",
            candidate_id,
            result.status,
            result.confidence,
        )
        return result

    # ------------------------------------------------------------------
    # LLM-driven path
    # ------------------------------------------------------------------

    async def _llm_run(
        self,
        *,
        candidate_id: str,
        candidate: CandidateLocation,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        task: str,
        intent: TaskIntent,
    ) -> VerificationResult | None:
        if not self.model_name:
            return None

        tools = make_verification_tools(
            hints=self.hints,
            candidate_id=candidate_id,
            candidate=candidate,
            candidate_state=None,
            trace_result=trace_result,
            related_alerts=related_alerts,
            related_rag_hits=related_rag_hits,
            task=task,
            intent=intent,
        )
        tools.append((VERIFICATION_FINISH_SCHEMA, _noop_async))

        initial_message = _build_verification_message(candidate_id, candidate, trace_result, intent, task)

        finish_args = await run_agent_loop(
            system_prompt=VERIFICATION_AGENT_PROMPT,
            tools=tools,
            initial_message=initial_message,
            model_name=self.model_name,
            max_steps=10,
            loop_name=f"security.verification:{candidate_id}",
            no_tool_call_retry_limit=1,
            no_tool_call_reminder=(
                "Use verification tools to inspect the candidate evidence or call _finish "
                "with a structured verification assessment."
            ),
            no_tool_call_fallback=_VERIFICATION_NO_TOOL_CALL_FALLBACK,
            llm_error_fallback=_VERIFICATION_LLM_ERROR_FALLBACK,
            max_steps_fallback=_VERIFICATION_MAX_STEPS_FALLBACK,
        )

        if finish_args is None:
            return None
        if finish_args.get("_loop_stop_reason"):
            return self._loop_stop_result(
                candidate_id=candidate_id,
                candidate=candidate,
                intent=intent,
                task=task,
                finish_args=finish_args,
            )

        status = finish_args.get("status", "need_more_context")
        if status not in {"confirmed", "rejected", "need_more_context"}:
            status = "need_more_context"
        confidence = _parse_float(finish_args.get("confidence"), default=0.45)
        explanation = finish_args.get("explanation", "")
        followup_queries: list[str] = finish_args.get("followup_queries") or []
        fix_patterns: list[str] = finish_args.get("recommended_fix_patterns") or []
        supporting_reasons: list[str] = finish_args.get("supporting_reasons") or []
        requirements = self.hints.confirmation_requirements(
            candidate,
            intent,
            trace_result,
            related_alerts,
            related_rag_hits,
            task=task,
        )

        if status == "confirmed":
            status, explanation, followup_queries, supporting_reasons = self._enforce_confirmation_policy(
                candidate=candidate,
                intent=intent,
                requested_status=status,
                explanation=explanation,
                followup_queries=followup_queries,
                supporting_reasons=supporting_reasons,
                requirements=requirements,
            )

        # Fall back to family fix patterns if LLM didn't provide them.
        if status == "confirmed" and not fix_patterns:
            fix_patterns = self.hints.get_fix_patterns(intent.vulnerability_family)

        # If LLM asked for more context but gave no queries, synthesize basic ones.
        if status == "need_more_context" and not followup_queries:
            followup_queries = [f"Expand source-to-sink trace for {candidate.file_path}"]

        return VerificationResult(
            candidate_id=candidate_id,
            location=candidate,
            status=status,
            confidence=max(0.0, min(1.0, confidence)),
            explanation=explanation,
            followup_queries=followup_queries,
            additional_alert_requests=intent.enabled_sast_tools[:1] if status == "need_more_context" else [],
            recommended_fix_patterns=fix_patterns,
            supporting_reasons=supporting_reasons,
            metadata={"task": task, "llm_driven": True, "confirmation_requirements": requirements},
        )

    def _loop_stop_result(
        self,
        *,
        candidate_id: str,
        candidate: CandidateLocation,
        intent: TaskIntent,
        task: str,
        finish_args: dict[str, Any],
    ) -> VerificationResult:
        stop_reason = str(finish_args.get("_loop_stop_reason") or "llm_error").strip()
        loop_error = str(finish_args.get("_loop_error") or "").strip()
        explanation = str(finish_args.get("explanation") or "").strip()
        reasons = [f"LLM verification stopped early: {stop_reason}."]
        if loop_error:
            reasons.append(loop_error)
        result = self.hints.build_need_more_context_result(
            candidate_id,
            candidate,
            intent,
            reasons,
            followup_queries=list(finish_args.get("followup_queries") or []),
        )
        if explanation:
            result.explanation = explanation
        elif loop_error:
            result.explanation = (
                "LLM verification stopped before a structured verdict was produced: "
                f"{loop_error}"
            )
        else:
            result.explanation = (
                "LLM verification stopped before a structured verdict was produced. "
                "Falling back to deterministic verification guidance."
            )
        result.metadata = {
            "task": task,
            "llm_driven": True,
            "llm_stop_reason": stop_reason,
            "llm_loop_error": loop_error,
            "fallback_from_loop_stop": True,
        }
        return result

    # ------------------------------------------------------------------
    # Rule-based fallback (original logic via backend)
    # ------------------------------------------------------------------

    def _fallback_run(
        self,
        *,
        candidate_id: str,
        candidate: CandidateLocation,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        task: str,
        intent: TaskIntent,
    ) -> VerificationResult:
        if trace_result is None:
            return self.hints.build_need_more_context_result(
                candidate_id, candidate, intent, ["Build a trace chain for this candidate."]
            )

        if not self._fallback_matches_family(intent, trace_result, related_alerts, related_rag_hits, task=task):
            return VerificationResult(
                candidate_id=candidate_id,
                location=candidate,
                status="rejected",
                confidence=max(0.2, trace_result.trace_confidence * 0.5),
                explanation="The reconstructed path does not match the requested vulnerability family.",
                supporting_reasons=["Trace signals belong to a different vulnerability family."],
            )

        if trace_result.trace_status == "broken" and intent.vulnerability_family != "native_cve":
            return self.hints.build_need_more_context_result(
                candidate_id,
                candidate,
                intent,
                ["Trace is broken and needs source or sink confirmation."],
                trace_result.followup_trace_queries,
            )

        reasons: list[str] = []
        source_present = bool(trace_result.source_nodes)
        sink_present = bool(trace_result.sink_nodes)
        protections_present = bool(trace_result.protection_nodes)
        if source_present:
            reasons.append("Found a source-like input node.")
        if sink_present:
            reasons.append("Found a sink-like operation relevant to the task.")
        if related_alerts:
            reasons.append("SAST provided supporting evidence.")
        if related_rag_hits:
            reasons.append("Retrieval found semantically related code context.")
        if protections_present:
            reasons.append("Potential protection nodes were detected and must be weighed.")

        confidence = trace_result.trace_confidence
        if related_alerts:
            confidence = min(1.0, confidence + 0.15)
        if related_rag_hits:
            confidence = min(1.0, confidence + 0.1)
        if protections_present:
            confidence = max(0.05, confidence - 0.15)

        requirements = self.hints.confirmation_requirements(
            candidate,
            intent,
            trace_result,
            related_alerts,
            related_rag_hits,
            task=task,
        )

        if requirements["confirmable"]:
            explanation = (
                "Candidate matches `native_cve`: sanitizer or crash evidence is tied to the candidate location."
                if intent.vulnerability_family == "native_cve"
                else (
                    f"Candidate matches `{intent.vulnerability_family}`: input-like data reaches "
                    "a relevant sink without strong evidence of neutralization."
                )
            )
            return VerificationResult(
                candidate_id=candidate_id,
                location=candidate,
                status="confirmed",
                confidence=confidence,
                explanation=explanation,
                recommended_fix_patterns=self.hints.get_fix_patterns(intent.vulnerability_family),
                supporting_reasons=reasons,
                metadata={"task": task, "confirmation_requirements": requirements},
            )

        if protections_present and trace_result.trace_status == "complete":
            return VerificationResult(
                candidate_id=candidate_id,
                location=candidate,
                status="rejected",
                confidence=max(0.2, confidence),
                explanation="The path includes candidate protections that currently look sufficient.",
                supporting_reasons=reasons,
                metadata={"task": task},
            )

        followup_queries = trace_result.followup_trace_queries or [f"Expand trace for {candidate.file_path}"]
        if requirements["missing_requirements"]:
            reasons = [*reasons, *requirements["missing_requirements"]]
        return self.hints.build_need_more_context_result(
            candidate_id, candidate, intent, reasons, followup_queries
        )

    # ------------------------------------------------------------------
    # Fallback helpers (kept; not the primary decision layer)
    # ------------------------------------------------------------------

    def _fallback_matches_family(
        self,
        intent: TaskIntent,
        trace_result: TraceResult,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        task: str = "",
    ) -> bool:
        return self.hints.matches_family(intent, trace_result, related_alerts, related_rag_hits, task=task)

    def _fallback_need_more_context(
        self,
        candidate_id: str,
        candidate: CandidateLocation,
        intent: TaskIntent,
        reasons: list[str],
        followup_queries: list[str] | None = None,
    ) -> VerificationResult:
        return self.hints.build_need_more_context_result(
            candidate_id, candidate, intent, reasons, followup_queries
        )

    def _enforce_confirmation_policy(
        self,
        *,
        candidate: CandidateLocation,
        intent: TaskIntent,
        requested_status: str,
        explanation: str,
        followup_queries: list[str],
        supporting_reasons: list[str],
        requirements: dict[str, Any],
    ) -> tuple[str, str, list[str], list[str]]:
        if requested_status != "confirmed" or requirements["confirmable"]:
            return requested_status, explanation, followup_queries, supporting_reasons

        missing = list(requirements.get("missing_requirements", []))
        reasons = list(dict.fromkeys([*supporting_reasons, *missing]))
        message = explanation.strip()
        if missing:
            gate_message = "Downgraded to need_more_context because confirmation requirements are missing: " + "; ".join(
                missing
            )
            message = f"{message} {gate_message}".strip() if message else gate_message
        queries = followup_queries or [f"Expand source-to-sink trace for {candidate.file_path}"]
        return "need_more_context", message, queries, reasons


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

async def _noop_async(**kwargs: Any) -> str:
    return json.dumps(kwargs)


def _parse_float(value: Any, *, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _build_verification_message(
    candidate_id: str,
    candidate: CandidateLocation,
    trace_result: TraceResult | None,
    intent: TaskIntent,
    task: str,
) -> str:
    lines = [
        f"Candidate ID: {candidate_id}",
        f"File: {candidate.file_path}",
        f"Symbol: {candidate.symbol or '(unknown)'}",
        f"Line range: {candidate.line_start}–{candidate.line_end}",
        f"Current confidence: {candidate.confidence:.2f}",
        f"Vulnerability family: {intent.vulnerability_family}",
        f"Task: {task}",
    ]
    if trace_result:
        lines.append(f"Trace status: {trace_result.trace_status} (confidence {trace_result.trace_confidence:.2f})")
    else:
        lines.append("No trace available.")
    lines.append(
        "\nPlease review the available evidence using the tools, then call _finish with your verdict."
    )
    return "\n".join(lines)
