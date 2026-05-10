"""LLM-driven retrieval agent with deterministic fallback.

The LLM decides which SAST tools to run, which queries to issue, and
which locations to consider most suspicious. Deterministic logic is
preserved in RetrievalBackend and used as a fallback.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from minisweagent.security.agent_tools.retrieval_tools import RETRIEVAL_FINISH_SCHEMA, make_retrieval_tools
from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.llm_loop import run_agent_loop
from minisweagent.security.models import (
    CandidateLocation,
    CrashAnchor,
    RetrievalResult,
    SecurityEvidence,
    SecurityFinding,
    TaskIntent,
)
from minisweagent.security.prompts import RETRIEVAL_AGENT_PROMPT

# How many lines around a crash anchor we expose as the candidate window. The
# trace-tool layer further clamps this if it exceeds its own ceiling, but for
# retrieval we want a reasonably tight window so SAST/MVS correlation does not
# bleed into unrelated functions.
_ANCHOR_CANDIDATE_HALF_WINDOW = 20

logger = logging.getLogger("security.retrieval")

_RETRIEVAL_NO_TOOL_CALL_FALLBACK = {"coverage_assessment": "LLM produced no tool calls."}
_RETRIEVAL_LLM_ERROR_FALLBACK = {"coverage_assessment": "LLM loop failed before completion."}
_RETRIEVAL_MAX_STEPS_FALLBACK = {"coverage_assessment": "LLM loop hit max steps."}


class RetrievalSubagent:
    """LLM-driven recall agent.

    Uses the LLM to decide which SAST tools to run and which queries to
    issue, guided by the task intent. Falls back to the deterministic
    RetrievalBackend logic when the LLM is unavailable or fails.
    """

    def __init__(
        self,
        *,
        retrieval_limit: int = 8,
        aci_repo_path: str = "",
        mvs_repo_path: str = "",
        mvs_mode: str = "",
        execution_env: Any = None,
        mvs_container_repo_path: str = "/opt/mcp-vector-search",
        mvs_container_runtime_path: str = "/opt/mvs-python",
        mvs_container_python: str = "python3",
        mvs_bootstrap_timeout: int = 900,
        mvs_search_timeout: int = 180,
        mvs_server_host: str = "",
        mvs_server_port: int = 0,
        mvs_server_connect_timeout: float = 30.0,
        model_name: str = "",
        backend: RetrievalBackend | None = None,
    ) -> None:
        self.retrieval_limit = retrieval_limit
        self.model_name = model_name
        self.backend = backend or RetrievalBackend(
            retrieval_limit=retrieval_limit,
            aci_repo_path=aci_repo_path,
            mvs_repo_path=mvs_repo_path,
            mvs_mode=mvs_mode,
            execution_env=execution_env,
            mvs_container_repo_path=mvs_container_repo_path,
            mvs_container_runtime_path=mvs_container_runtime_path,
            mvs_container_python=mvs_container_python,
            mvs_bootstrap_timeout=mvs_bootstrap_timeout,
            mvs_search_timeout=mvs_search_timeout,
            mvs_server_host=mvs_server_host,
            mvs_server_port=mvs_server_port,
            mvs_server_connect_timeout=mvs_server_connect_timeout,
        )

    async def run(
        self,
        *,
        task: str,
        intent: TaskIntent,
        project_root: Path,
        candidate_summary: dict[str, Any] | None = None,
        previous_alerts: list[SecurityFinding] | None = None,
        followup_constraints: list[str] | None = None,
        crash_anchors: list[CrashAnchor] | None = None,
    ) -> RetrievalResult:
        """Run retrieval — LLM-driven with deterministic fallback."""
        anchors = list(crash_anchors or [])
        logger.info(
            "retrieval: start project_root=%s model=%s crash_anchors=%d",
            project_root,
            self.model_name or "(none → fallback)",
            len(anchors),
        )
        result = await self._llm_run(
            task=task,
            intent=intent,
            project_root=project_root,
            candidate_summary=candidate_summary,
            previous_alerts=previous_alerts or [],
            followup_constraints=followup_constraints or [],
            crash_anchors=anchors,
        )
        if result is not None:
            result = self._inject_anchor_candidates(result, anchors)
            logger.info(
                "retrieval: complete alerts=%d rag_hits=%d correlated=%d top_locations=%d",
                len(result.alerts),
                len(result.rag_hits),
                len(result.correlated_candidates),
                len(result.top_locations),
            )
            return result
        logger.info("LLM retrieval unavailable; using deterministic fallback")
        result = await self._fallback_run(
            task=task,
            intent=intent,
            project_root=project_root,
            candidate_summary=candidate_summary,
            previous_alerts=previous_alerts or [],
            followup_constraints=followup_constraints or [],
        )
        result = self._inject_anchor_candidates(result, anchors)
        logger.info(
            "retrieval: complete (deterministic) alerts=%d rag_hits=%d correlated=%d top_locations=%d",
            len(result.alerts),
            len(result.rag_hits),
            len(result.correlated_candidates),
            len(result.top_locations),
        )
        return result

    # ------------------------------------------------------------------
    # LLM-driven path
    # ------------------------------------------------------------------

    async def _llm_run(
        self,
        *,
        task: str,
        intent: TaskIntent,
        project_root: Path,
        candidate_summary: dict[str, Any] | None,
        previous_alerts: list[SecurityFinding],
        followup_constraints: list[str],
        crash_anchors: list[CrashAnchor],
    ) -> RetrievalResult | None:
        """Attempt an LLM-driven retrieval pass. Returns None on failure."""
        if not self.model_name:
            return None

        gathered_alerts: list[SecurityFinding] = []
        gathered_hits: list[SecurityEvidence] = []
        backend_degradations: list[dict[str, Any]] = []

        tools = make_retrieval_tools(
            backend=self.backend,
            project_root=project_root,
            task=task,
            intent=intent,
            followup_constraints=followup_constraints,
            previous_alerts=previous_alerts,
            gathered_alerts=gathered_alerts,
            gathered_hits=gathered_hits,
            degradation_notices=backend_degradations,
        )
        tools.append((RETRIEVAL_FINISH_SCHEMA, _noop_async))

        initial_message = _build_retrieval_message(
            task, intent, candidate_summary, followup_constraints, crash_anchors
        )

        finish_args = await run_agent_loop(
            system_prompt=RETRIEVAL_AGENT_PROMPT,
            tools=tools,
            initial_message=initial_message,
            model_name=self.model_name,
            max_steps=12,
            loop_name="security.retrieval",
            no_tool_call_retry_limit=1,
            no_tool_call_reminder=(
                "Use retrieval tools to gather static alerts or retrieval hits, or call "
                "_finish with your current coverage assessment."
            ),
            no_tool_call_fallback=_RETRIEVAL_NO_TOOL_CALL_FALLBACK,
            llm_error_fallback=_RETRIEVAL_LLM_ERROR_FALLBACK,
            max_steps_fallback=_RETRIEVAL_MAX_STEPS_FALLBACK,
        )

        fa = finish_args or {}
        if (
            (finish_args is None or fa.get("_loop_stop_reason"))
            and not gathered_alerts
            and not gathered_hits
            and not backend_degradations
        ):
            return None

        all_alerts = gathered_alerts + previous_alerts
        correlated = self.backend.correlate(all_alerts, gathered_hits, intent)

        # Honour LLM's priority ranking if provided.
        priority_files: list[str] = fa.get("top_suspicious_files", [])
        if priority_files:
            priority_set = {f: idx for idx, f in enumerate(priority_files)}
            correlated.sort(
                key=lambda c: (priority_set.get(c.file_path, 999), -c.confidence)
            )

        top = correlated[: self.retrieval_limit]
        gaps = self.backend.coverage_gaps(all_alerts, gathered_hits, top, candidate_summary or {})
        gaps.extend(_format_backend_degradation_gaps(backend_degradations))
        if fa.get("coverage_assessment"):
            gaps.insert(0, fa["coverage_assessment"])

        return RetrievalResult(
            alerts=all_alerts,
            rag_hits=gathered_hits,
            correlated_candidates=correlated,
            top_locations=top,
            coverage_gaps=gaps,
            new_candidates=correlated,
            candidate_updates={},
            metadata={
                "queries": self.backend.expanded_queries(task, intent, followup_constraints),
                "tools": self.backend.select_tools(intent),
                "candidate_summary_size": len(candidate_summary or {}),
                "llm_driven": True,
                "llm_stop_reason": fa.get("_loop_stop_reason", ""),
                "llm_no_tool_calls": bool(fa.get("_no_tool_calls")),
                "backend_degradations": backend_degradations,
            },
        )

    # ------------------------------------------------------------------
    # Deterministic fallback (original logic, now delegating to backend)
    # ------------------------------------------------------------------

    async def _fallback_run(
        self,
        *,
        task: str,
        intent: TaskIntent,
        project_root: Path,
        candidate_summary: dict[str, Any] | None,
        previous_alerts: list[SecurityFinding],
        followup_constraints: list[str],
    ) -> RetrievalResult:
        tools = self._fallback_select_tools(intent)
        alerts = self._fallback_run_sast(project_root, tools)
        if previous_alerts:
            alerts = alerts + previous_alerts
        rag_hits = await self.backend.run_retrieval(task, intent, project_root, followup_constraints)
        correlated = self.backend.correlate(alerts, rag_hits, intent)
        top = correlated[: self.retrieval_limit]
        gaps = self.backend.coverage_gaps(alerts, rag_hits, top, candidate_summary or {})
        return RetrievalResult(
            alerts=alerts,
            rag_hits=rag_hits,
            correlated_candidates=correlated,
            top_locations=top,
            coverage_gaps=gaps,
            new_candidates=correlated,
            candidate_updates={},
            metadata={
                "queries": self.backend.expanded_queries(task, intent, followup_constraints),
                "tools": tools,
                "candidate_summary_size": len(candidate_summary or {}),
            },
        )

    # ------------------------------------------------------------------
    # Fallback helpers (kept as private; not the primary decision layer)
    # ------------------------------------------------------------------

    def _fallback_select_tools(self, intent: TaskIntent) -> list[str]:
        return self.backend.select_tools(intent)

    def _fallback_run_sast(self, project_root: Path, tools: list[str]) -> list[SecurityFinding]:
        return self.backend.run_sast(project_root, tools)

    def _fallback_expanded_queries(
        self, task: str, intent: TaskIntent, followup_constraints: list[str]
    ) -> list[str]:
        return self.backend.expanded_queries(task, intent, followup_constraints)

    def _fallback_correlate(
        self,
        alerts: list[SecurityFinding],
        rag_hits: list[SecurityEvidence],
        intent: TaskIntent,
    ) -> list[CandidateLocation]:
        return self.backend.correlate(alerts, rag_hits, intent)

    def _fallback_candidate_confidence(
        self,
        alerts: list[SecurityFinding],
        rag_hits: list[SecurityEvidence],
        intent: TaskIntent,
    ) -> float:
        return self.backend.candidate_confidence(alerts, rag_hits, intent)

    # ------------------------------------------------------------------
    # Crash-anchor injection
    # ------------------------------------------------------------------

    def _inject_anchor_candidates(
        self,
        result: RetrievalResult,
        crash_anchors: list[CrashAnchor],
    ) -> RetrievalResult:
        """Inject narrow candidate windows derived from crash anchors.

        For each anchor we generate a high-confidence ``CandidateLocation`` if
        no existing candidate covers (file, line). Anchor candidates are
        prepended to ``correlated_candidates`` / ``top_locations`` so the trace
        loop investigates the actual crash site first.
        """
        if not crash_anchors:
            return result

        anchor_candidates = _candidates_from_anchors(crash_anchors)
        if not anchor_candidates:
            return result

        merged: list[CandidateLocation] = []
        seen: set[tuple[str, int | None, int | None]] = set()

        def _key(c: CandidateLocation) -> tuple[str, int | None, int | None]:
            return (
                _normalise_relative_path(c.file_path),
                c.line_start,
                c.line_end,
            )

        existing_files: set[str] = {
            _normalise_relative_path(c.file_path) for c in result.correlated_candidates
        }
        for anchor_cand in anchor_candidates:
            anchor_norm = _normalise_relative_path(anchor_cand.file_path)
            anchor_line = int(anchor_cand.metadata.get("anchor_line") or anchor_cand.line_start or 0)
            if any(
                _normalise_relative_path(c.file_path) == anchor_norm
                and c.line_start is not None
                and c.line_end is not None
                and c.line_start <= anchor_line <= c.line_end
                for c in result.correlated_candidates
            ):
                continue
            key = _key(anchor_cand)
            if key in seen:
                continue
            seen.add(key)
            merged.append(anchor_cand)

        for c in result.correlated_candidates:
            key = _key(c)
            if key in seen:
                continue
            seen.add(key)
            merged.append(c)

        new_top = merged[: self.retrieval_limit]
        metadata = dict(result.metadata)
        metadata["crash_anchor_candidates"] = [c.model_dump(mode="json") for c in anchor_candidates]
        if anchor_candidates:
            existing_gap_msg = "Pinned crash-site anchors as primary candidates."
            gaps = list(result.coverage_gaps)
            if existing_gap_msg not in gaps:
                gaps.insert(0, existing_gap_msg)
        else:
            gaps = list(result.coverage_gaps)

        new_candidates = list(result.new_candidates)
        for anchor_cand in anchor_candidates:
            anchor_norm = _normalise_relative_path(anchor_cand.file_path)
            if anchor_norm in existing_files:
                continue
            new_candidates.insert(0, anchor_cand)
            existing_files.add(anchor_norm)

        return result.model_copy(
            update={
                "correlated_candidates": merged,
                "top_locations": new_top,
                "new_candidates": new_candidates,
                "coverage_gaps": gaps,
                "metadata": metadata,
            }
        )


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

async def _noop_async(**kwargs: Any) -> str:
    """Placeholder handler for the _finish tool (loop catches _finish before calling this)."""
    return json.dumps(kwargs)


def _format_backend_degradation_gaps(notices: list[dict[str, Any]]) -> list[str]:
    gaps: list[str] = []
    seen: set[str] = set()
    for notice in notices:
        backend = str(notice.get("backend", "backend"))
        operation = str(notice.get("operation", "operation"))
        status = str(notice.get("status", "error"))
        error = str(notice.get("error", "")).strip()
        message = f"{backend} {operation} degraded ({status})"
        if error:
            message += f": {error}"
        if message not in seen:
            seen.add(message)
            gaps.append(message)
    return gaps


def _normalise_relative_path(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").lstrip("./")


def _candidates_from_anchors(anchors: list[CrashAnchor]) -> list[CandidateLocation]:
    """Convert crash anchors into narrow ``CandidateLocation`` seeds."""
    candidates: list[CandidateLocation] = []
    seen: set[tuple[str, int]] = set()
    for index, anchor in enumerate(anchors):
        path = _normalise_relative_path(anchor.file_path)
        if not path or anchor.line <= 0:
            continue
        key = (path, anchor.line)
        if key in seen:
            continue
        seen.add(key)
        line_start = max(1, anchor.line - _ANCHOR_CANDIDATE_HALF_WINDOW)
        line_end = anchor.line + _ANCHOR_CANDIDATE_HALF_WINDOW
        # Highest-priority anchor (frame 0 / first match) gets confidence 0.95;
        # later frames receive a small decay so the immediate crash site stays
        # at the top.
        confidence = max(0.6, 0.95 - 0.05 * index)
        signals = ["sanitizer:asan"]
        if anchor.severity:
            signals.append(f"asan:{anchor.severity}")
        candidates.append(
            CandidateLocation(
                file_path=path,
                symbol=anchor.symbol or "",
                line_start=line_start,
                line_end=line_end,
                confidence=confidence,
                source_signals=signals,
                evidence_refs=[],
                metadata={
                    "crash_anchor": True,
                    "anchor_line": anchor.line,
                    "anchor_column": anchor.column,
                    "anchor_frame": anchor.frame,
                    "anchor_severity": anchor.severity,
                    "anchor_source": anchor.source,
                },
            )
        )
    return candidates


def _build_retrieval_message(
    task: str,
    intent: TaskIntent,
    candidate_summary: dict[str, Any] | None,
    followup_constraints: list[str],
    crash_anchors: list[CrashAnchor] | None = None,
) -> str:
    lines = [
        f"Task: {task}",
        f"Vulnerability family: {intent.vulnerability_family}",
        f"CWE IDs: {', '.join(intent.cwe_ids) or 'none'}",
        f"Preferred tags: {', '.join(intent.preferred_tags)}",
        f"Excluded tags: {', '.join(intent.excluded_tags)}",
        f"Follow-up constraints: {', '.join(followup_constraints) or 'none'}",
    ]
    if candidate_summary:
        lines.append(f"Known candidates: {len(candidate_summary)} from previous run")
    else:
        lines.append("No candidates from previous runs — this is a fresh scan.")
    if crash_anchors:
        lines.append("")
        lines.append(
            "Sanitizer crash-site anchors (treat as primary suspect locations; "
            "narrow your retrieval / SAST scope around them):"
        )
        for idx, anchor in enumerate(crash_anchors):
            descriptor = (
                f"  - frame={anchor.frame if anchor.frame is not None else idx} "
                f"file={anchor.file_path} line={anchor.line}"
            )
            if anchor.column is not None:
                descriptor += f" col={anchor.column}"
            if anchor.symbol:
                descriptor += f" symbol={anchor.symbol}"
            if anchor.severity:
                descriptor += f" severity={anchor.severity}"
            lines.append(descriptor)
    lines.append(
        "\nPlease run the appropriate SAST tools and semantic searches, "
        "then call _finish with your coverage assessment and top suspicious files."
    )
    return "\n".join(lines)
