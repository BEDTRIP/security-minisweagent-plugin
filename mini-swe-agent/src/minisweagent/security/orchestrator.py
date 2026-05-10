"""LLM-driven security orchestration dispatcher with deterministic fallback.

The LLM decides when to run retrieval, which candidates to trace, which
to verify, and when to stop. Deterministic candidate selection and loop
control are preserved as _fallback_* methods.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any
from uuid import uuid4

from minisweagent.security.agent_tools.orchestrator_tools import (
    ORCHESTRATOR_FINISH_SCHEMA,
    make_orchestrator_tools,
)
from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.llm_loop import run_agent_loop
from minisweagent.security.models import (
    CandidateHistoryEvent,
    CandidateLocation,
    CandidateState,
    FinalSecurityReport,
    RunRequest,
    RunResult,
    TraceNode,
    TraceRequest,
    TraceResult,
)
from minisweagent.security.prompts import ORCHESTRATOR_PROMPT
from minisweagent.security.retrieval import RetrievalSubagent
from minisweagent.security.trace import TraceSubagent
from minisweagent.security.verification import VerificationSubagent

logger = logging.getLogger("security.orchestrator")

_MAX_ORCHESTRATOR_LOOP_STEPS = 24

_ORCHESTRATOR_NO_TOOL_CALL_FALLBACK = {"stop_reason": "LLM produced no tool calls."}
_ORCHESTRATOR_LLM_ERROR_FALLBACK = {"stop_reason": "LLM loop failed before completion."}
_ORCHESTRATOR_MAX_STEPS_FALLBACK = {"stop_reason": "LLM loop exceeded max steps."}


class SecurityOrchestrator:
    """LLM-driven coordinator for a single security investigation run.

    The LLM uses tools (launch_retrieval, launch_trace, launch_verification,
    apply_candidate_updates, build_final_report) to drive the investigation.
    Falls back to the original deterministic loop when the LLM is unavailable.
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
        joern_enabled: bool = False,
        joern_mode: str = "",
        joern_container_runtime_path: str = "/opt/joern",
        joern_container_cache_path: str = "/opt/joern-cache",
        joern_bootstrap_timeout: int = 900,
        joern_query_timeout: int = 180,
        model_name: str = "",
        orchestrator_model_name: str = "",
        retrieval_model_name: str = "",
        trace_model_name: str = "",
        verification_model_name: str = "",
    ) -> None:
        self.retrieval_limit = retrieval_limit
        # Per-subagent model selection.  ``model_name`` is the coarse fallback
        # used when an individual ``<subagent>_model_name`` is left empty.  This
        # lets callers pin the cost-sensitive orchestrator+verification on a
        # stronger model while keeping retrieval/trace on the cheap default,
        # without breaking older callers that only pass ``model_name``.
        self.model_name = orchestrator_model_name or model_name
        self.retrieval_model_name = retrieval_model_name or model_name
        self.trace_model_name = trace_model_name or model_name
        self.verification_model_name = verification_model_name or model_name
        # MVS RPC sidecar coordinates only apply when mvs_mode == "rpc_server".
        # The Joern client never uses them, so we keep them on the orchestrator
        # only to thread them down to the retrieval/trace MVS clients.
        retrieval_backend = RetrievalBackend(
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
        self.retrieval = RetrievalSubagent(
            retrieval_limit=retrieval_limit,
            model_name=self.retrieval_model_name,
            backend=retrieval_backend,
        )
        # Joern only knows host or docker_exec — never propagate "rpc_server"
        # (which is MVS-only) into the Joern client.
        joern_effective_mode = joern_mode if joern_mode else (
            mvs_mode if mvs_mode == "docker_exec" else ""
        )
        self.trace = TraceSubagent(
            model_name=self.trace_model_name,
            retrieval_backend=retrieval_backend,
            joern_enabled=joern_enabled,
            joern_mode=joern_effective_mode,
            execution_env=execution_env,
            joern_container_runtime_path=joern_container_runtime_path,
            joern_container_cache_path=joern_container_cache_path,
            joern_bootstrap_timeout=joern_bootstrap_timeout,
            joern_query_timeout=joern_query_timeout,
        )
        self.verification = VerificationSubagent(model_name=self.verification_model_name)

    async def run(self, request: RunRequest) -> RunResult:
        """Run the orchestration cycle — LLM-driven with deterministic fallback."""
        run_id = f"run_{uuid4().hex[:8]}"
        candidate_states = self._seed_candidate_states(request)

        result = await self._llm_run(run_id, request, candidate_states)
        if result is not None:
            logger.info(
                "orchestrator: finished LLM-driven run run_id=%s meta=%s",
                run_id,
                result.run_metadata,
            )
            return result

        logger.info(
            "orchestrator: LLM path unavailable; deterministic fallback run_id=%s",
            run_id,
        )
        return await self._fallback_run(run_id, request, candidate_states)

    # ------------------------------------------------------------------
    # LLM-driven path
    # ------------------------------------------------------------------

    async def _llm_run(
        self,
        run_id: str,
        request: RunRequest,
        candidate_states: dict[str, CandidateState],
    ) -> RunResult | None:
        if not self.model_name:
            logger.info(
                "orchestrator: skip LLM path (empty security model name) run_id=%s",
                run_id,
            )
            return None

        logger.info(
            "orchestrator: LLM path start run_id=%s run_mode=%s max_iterations=%d "
            "project_root=%s seed_states=%d",
            run_id,
            request.run_mode,
            request.max_iterations,
            request.project_root,
            len(candidate_states),
        )

        counters: dict[str, int] = {
            "iteration": 0,
            "retrieval": 0,
            "trace": 0,
            "verification": 0,
        }

        tools = make_orchestrator_tools(
            request=request,
            candidate_states=candidate_states,
            retrieval_subagent=self.retrieval,
            trace_subagent=self.trace,
            verification_subagent=self.verification,
            counters=counters,
            orchestrator=self,
        )
        tools.append((ORCHESTRATOR_FINISH_SCHEMA, _noop_async))

        initial_message = _build_orchestrator_message(request, candidate_states)

        finish_args = await run_agent_loop(
            system_prompt=ORCHESTRATOR_PROMPT,
            tools=tools,
            initial_message=initial_message,
            model_name=self.model_name,
            max_steps=min(request.max_iterations * 8, _MAX_ORCHESTRATOR_LOOP_STEPS),
            loop_name=f"orchestrator:{run_id}",
            no_tool_call_retry_limit=1,
            no_tool_call_reminder=(
                "Call retrieval/trace/verification tools to gather evidence, or call "
                "_finish with the best available structured report."
            ),
            no_tool_call_fallback=_ORCHESTRATOR_NO_TOOL_CALL_FALLBACK,
            llm_error_fallback=_ORCHESTRATOR_LLM_ERROR_FALLBACK,
            max_steps_fallback=_ORCHESTRATOR_MAX_STEPS_FALLBACK,
        )

        fa = finish_args or {}
        if (finish_args is None or fa.get("_loop_stop_reason")) and not candidate_states:
            return None

        final_report = self._build_final_report(request, candidate_states)
        if self._should_retry_with_fallback(fa, final_report, candidate_states):
            logger.info(
                "orchestrator: rejecting neutral LLM finish due to backend degradation "
                "run_id=%s degradations=%d candidates=%d",
                run_id,
                int(final_report.metadata.get("backend_degradation_count", 0) or 0),
                len(candidate_states),
            )
            return None
        stop_reason = self._compose_stop_reason(fa, final_report)
        candidate_artifact_refs = {
            cid: state.artifact_refs for cid, state in candidate_states.items()
        }
        return RunResult(
            run_id=run_id,
            run_mode=request.run_mode,
            final_report=final_report,
            candidate_states_snapshot=candidate_states,
            candidate_artifact_refs=candidate_artifact_refs,
            run_metadata={
                "iterations": counters["iteration"],
                "retrieval_pass_count": counters["retrieval"],
                "trace_pass_count": counters["trace"],
                "verification_pass_count": counters["verification"],
                "llm_driven": True,
                "stop_reason": stop_reason,
                "backend_degradation_count": int(final_report.metadata.get("backend_degradation_count", 0) or 0),
            },
        )

    # ------------------------------------------------------------------
    # Deterministic fallback (original orchestration loop)
    # ------------------------------------------------------------------

    async def _fallback_run(
        self,
        run_id: str,
        request: RunRequest,
        candidate_states: dict[str, CandidateState],
    ) -> RunResult:
        iteration_count = 0
        retrieval_pass_count = 0
        trace_pass_count = 0
        verification_pass_count = 0
        should_retrieve = request.run_mode == "fresh_scan" or not candidate_states
        project_root = Path(request.project_root)

        logger.info(
            "orchestrator fallback: start run_id=%s run_mode=%s max_iterations=%d "
            "project_root=%s initial_candidates=%d should_retrieve_first=%s",
            run_id,
            request.run_mode,
            request.max_iterations,
            request.project_root,
            len(candidate_states),
            should_retrieve,
        )

        while iteration_count < request.max_iterations:
            iteration_count += 1
            logger.info(
                "orchestrator fallback: iteration %d/%d candidates=%d",
                iteration_count,
                request.max_iterations,
                len(candidate_states),
            )
            if should_retrieve:
                logger.info("orchestrator fallback: invoking retrieval subagent")
                retrieval_result = await self.retrieval.run(
                    task=request.task,
                    intent=request.intent,
                    project_root=project_root,
                    candidate_summary=self._candidate_summary(candidate_states),
                    previous_alerts=self._pending_alerts(candidate_states),
                    followup_constraints=self._fallback_followup_queries(candidate_states),
                    crash_anchors=list(request.crash_anchors),
                )
                self._apply_retrieval_result(candidate_states, retrieval_result, iteration_count)
                retrieval_pass_count += 1

            trace_ids = self._fallback_select_trace_candidates(candidate_states)
            if trace_ids:
                logger.info(
                    "orchestrator fallback: tracing %d candidate(s): %s",
                    len(trace_ids),
                    trace_ids,
                )
            for candidate_id in trace_ids:
                state = candidate_states[candidate_id]
                trace_result = await self.trace.run(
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
                        iteration=iteration_count,
                        stage="trace",
                        event=trace_result.trace_status,
                        reason=", ".join(trace_result.missing_links) or "Trace reconstructed.",
                    )
                )
                trace_pass_count += 1

            verification_ids = self._fallback_select_verification_candidates(candidate_states)
            if verification_ids:
                logger.info(
                    "orchestrator fallback: verifying %d candidate(s): %s",
                    len(verification_ids),
                    verification_ids,
                )
            for candidate_id in verification_ids:
                state = candidate_states[candidate_id]
                verification_result = await self.verification.run(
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
                        iteration=iteration_count,
                        stage="verification",
                        event=verification_result.status,
                        reason=verification_result.explanation,
                    )
                )
                verification_pass_count += 1

            should_retrieve = self._fallback_should_continue(
                candidate_states, iteration_count, request.max_iterations
            )
            if not should_retrieve:
                break

        final_report = self._build_final_report(request, candidate_states)
        candidate_artifact_refs = {
            cid: state.artifact_refs for cid, state in candidate_states.items()
        }
        logger.info(
            "orchestrator fallback: complete run_id=%s iterations=%d "
            "retrieval_passes=%d trace_passes=%d verification_passes=%d",
            run_id,
            iteration_count,
            retrieval_pass_count,
            trace_pass_count,
            verification_pass_count,
        )
        return RunResult(
            run_id=run_id,
            run_mode=request.run_mode,
            final_report=final_report,
            candidate_states_snapshot=candidate_states,
            candidate_artifact_refs=candidate_artifact_refs,
            run_metadata={
                "iterations": iteration_count,
                "retrieval_pass_count": retrieval_pass_count,
                "trace_pass_count": trace_pass_count,
                "verification_pass_count": verification_pass_count,
            },
        )

    # ------------------------------------------------------------------
    # Shared helpers (used by both LLM and fallback paths)
    # ------------------------------------------------------------------

    def _seed_candidate_states(self, request: RunRequest) -> dict[str, CandidateState]:
        previous = (request.previous_run_context or {}).get("candidate_states", {})
        seeded: dict[str, CandidateState] = {}
        for candidate_id in request.seed_candidates:
            state = previous.get(candidate_id)
            if state is None:
                continue
            seeded_state = (
                state.model_copy(deep=True)
                if isinstance(state, CandidateState)
                else CandidateState.model_validate(state)
            )
            seeded_state.status = "pending_recheck" if request.run_mode != "fresh_scan" else "pending"
            seeded[candidate_id] = seeded_state
        return seeded

    def _apply_retrieval_result(
        self,
        candidate_states: dict[str, CandidateState],
        retrieval_result: Any,
        iteration_count: int,
    ) -> None:
        for candidate in retrieval_result.correlated_candidates:
            candidate_id = self._candidate_id(candidate)
            existing = candidate_states.get(candidate_id)
            matched_alerts = self._match_alerts(candidate, retrieval_result.alerts)
            matched_hits = self._match_hits(candidate, retrieval_result.rag_hits)
            if existing is None:
                candidate_states[candidate_id] = CandidateState(
                    candidate=candidate,
                    status="pending",
                    current_confidence=candidate.confidence,
                    source_signals=candidate.source_signals,
                    evidence_refs=candidate.evidence_refs,
                    alerts=matched_alerts,
                    rag_hits=matched_hits,
                    retrieval_iterations=1,
                    history=[
                        CandidateHistoryEvent(
                            iteration=iteration_count,
                            stage="retrieval",
                            event="created",
                            reason=", ".join(candidate.source_signals) or "Correlated retrieval candidate.",
                        )
                    ],
                )
                continue
            existing.candidate = candidate
            existing.status = "pending"
            existing.current_confidence = max(existing.current_confidence, candidate.confidence)
            existing.source_signals = list(
                dict.fromkeys([*existing.source_signals, *candidate.source_signals])
            )
            existing.evidence_refs = list(
                dict.fromkeys([*existing.evidence_refs, *candidate.evidence_refs])
            )
            existing.alerts = self._merge_items(
                existing.alerts, matched_alerts, key=lambda a: a.location_key
            )
            existing.rag_hits = self._merge_items(
                existing.rag_hits, matched_hits, key=lambda h: h.location_key
            )
            existing.retrieval_iterations += 1
            existing.history.append(
                CandidateHistoryEvent(
                    iteration=iteration_count,
                    stage="retrieval",
                    event="updated",
                    reason=", ".join(candidate.source_signals) or "Updated with new retrieval evidence.",
                )
            )

    def _candidate_id(self, candidate: CandidateLocation) -> str:
        base = f"{candidate.file_path}:{candidate.symbol}:{candidate.line_start}:{candidate.line_end}"
        digest = hashlib.sha1(base.encode()).hexdigest()[:12]
        return f"cand_{digest}"

    def _match_alerts(self, candidate: CandidateLocation, alerts: list) -> list:
        return [
            a
            for a in alerts
            if a.file_path == candidate.file_path
            and (candidate.line_start is None or a.line is None or abs(a.line - candidate.line_start) <= 40)
        ]

    def _match_hits(self, candidate: CandidateLocation, hits: list) -> list:
        return [
            h
            for h in hits
            if h.file_path == candidate.file_path
            and (
                candidate.line_start is None
                or h.line_start is None
                or abs(h.line_start - candidate.line_start) <= 80
            )
        ]

    def _merge_items(self, current: list, new_items: list, *, key: Any) -> list:
        merged = {key(item): item for item in current}
        for item in new_items:
            merged[key(item)] = item
        return list(merged.values())

    def _candidate_summary(
        self, candidate_states: dict[str, CandidateState]
    ) -> dict[str, dict[str, object]]:
        return {
            cid: {
                "file_path": state.candidate.file_path,
                "status": state.status,
                "confidence": state.current_confidence,
            }
            for cid, state in candidate_states.items()
        }

    def _pending_alerts(self, candidate_states: dict[str, CandidateState]) -> list:
        return [alert for state in candidate_states.values() for alert in state.alerts]

    def _build_final_report(
        self, request: RunRequest, candidate_states: dict[str, CandidateState]
    ) -> FinalSecurityReport:
        confirmed = [s for s in candidate_states.values() if self._authoritative_status(s) == "confirmed"]
        unresolved = [s for s in candidate_states.values() if self._authoritative_status(s) == "need_more_context"]
        suspicious = sorted(
            confirmed + unresolved,
            key=lambda s: s.current_confidence or s.candidate.confidence,
            reverse=True,
        )
        actionable = sorted(
            confirmed,
            key=lambda s: s.current_confidence or s.candidate.confidence,
            reverse=True,
        )
        verification_results = [
            s.last_verification_result
            for s in candidate_states.values()
            if s.last_verification_result is not None
        ]
        remediation_summary = list(
            dict.fromkeys(
                pattern for s in confirmed for pattern in s.recommended_fix_patterns
            )
        )
        index_status = request.metadata.get("index_status")
        backend_degradations = self._collect_backend_degradations(request, candidate_states)
        backend_degradation_summaries = self._backend_degradation_summaries(backend_degradations)
        blocked_by_backend_degradation = bool(backend_degradations and unresolved and not confirmed)
        allow_patching = bool(actionable)
        patching_mode = "normal" if allow_patching else "investigate_only"
        # Confirmed candidates often arrive at chunk granularity (e.g.
        # ``line_start=1, line_end=151`` covering a whole file region).  When
        # we have a more specific ``crash_anchor`` sink in the trace_chain
        # whose file matches the candidate, fold its precise line/symbol back
        # into the candidate so the fixer prompt points at the exact row
        # instead of "open file".  Without this tightening the fixer tends
        # to default to the ASAN top-of-stack file from the raw task text.
        actionable_candidates = [
            self._tighten_candidate_from_trace(s.candidate, s.trace_result)
            for s in actionable[: self.retrieval_limit]
        ]
        suspicious_candidates = [
            self._tighten_candidate_from_trace(s.candidate, s.trace_result)
            for s in suspicious[: self.retrieval_limit]
        ]
        return FinalSecurityReport(
            task=request.task,
            intent=request.intent,
            index_status=index_status,
            suspicious_locations=suspicious_candidates,
            actionable_locations=actionable_candidates,
            verification_results=verification_results,
            unresolved_items=[s.candidate for s in unresolved],
            remediation_summary=remediation_summary,
            candidate_states=candidate_states,
            metadata={
                "run_mode": request.run_mode,
                "backend_degradations": backend_degradations,
                "backend_degradation_count": len(backend_degradations),
                "backend_degradation_summaries": backend_degradation_summaries,
                "blocked_by_backend_degradation": blocked_by_backend_degradation,
                "allow_patching": allow_patching,
                "patching_mode": patching_mode,
                "actionable_candidate_count": len(actionable),
                "suspicious_candidate_count": len(suspicious),
                "remediation_blocked_reason": (
                    "backend_degradation"
                    if blocked_by_backend_degradation
                    else ("no_confirmed_candidates" if not allow_patching else "")
                ),
            },
        )

    def _authoritative_status(self, state: CandidateState) -> str:
        if state.last_verification_result is not None:
            return state.last_verification_result.status
        return state.status

    @staticmethod
    def _tighten_candidate_from_trace(
        candidate: CandidateLocation,
        trace_result: TraceResult | None,
    ) -> CandidateLocation:
        """Narrow a chunk-level candidate to the most specific trace row.

        Confirmed candidates frequently come from RAG chunk hits whose
        ``line_start``/``line_end`` cover a whole file slice (e.g. 1..151).
        The trace pipeline however usually attaches a precise sanitizer-backed
        sink — a ``crash_anchor:<file>:<line>`` node — whose ``file_path``
        matches the candidate and whose ``line_start``/``line_end`` pin the
        exact crashing row.  When we find such a node, return a copy of the
        candidate with the tighter coordinates.

        We only narrow; never widen.  If the candidate already has a small
        precise window (line_end - line_start <= ``_PRECISE_LINE_WINDOW``),
        we leave it alone — assume the upstream stage knew what it was
        doing.

        Selection rules for the trace node (lower score wins):

          1. ``file_path`` must match the candidate's file (case-insensitive,
             with ``\\`` -> ``/`` normalisation).
          2. **Symbol match is REQUIRED when the candidate has a symbol.**
             A sink at ``njs_function.c:600 in njs_function_call2`` must NOT
             be used to tighten a candidate whose symbol is
             ``njs_function_native_call`` — those are two different functions
             that just happen to live in the same file.  Without this guard
             the tightener was mis-attributing crash-anchor frames across
             functions (regression seen on njs.cve-2022-32414, where the
             confirmed candidate ``njs_function_native_call`` was tightened
             to line 600 ``njs_function_call2``).
          3. Prefer ``kind == "sink"`` (crash anchor / dataflow sink),
             then ``"source"``, then ``"boundary"``.
          4. Prefer the smallest line range; ties broken by lowest line.
          5. ``line_start`` must be a positive int.

        Symbol comparison is case-insensitive and tolerates leading
        scope qualifiers (e.g. ``Foo::bar`` matches ``bar``).  When the
        candidate has no symbol, any matching-file node is eligible.
        """
        if trace_result is None:
            return candidate
        existing_window = (
            (candidate.line_end or candidate.line_start) - (candidate.line_start or 0)
            if candidate.line_start is not None
            else None
        )
        if existing_window is not None and existing_window <= SecurityOrchestrator._PRECISE_LINE_WINDOW:
            return candidate

        candidate_file = (candidate.file_path or "").replace("\\", "/").strip().lower().lstrip("./")
        if not candidate_file:
            return candidate

        candidate_symbol = SecurityOrchestrator._normalize_symbol(candidate.symbol)

        def _node_score(node: TraceNode) -> tuple[int, int, int]:
            kind_priority = {"sink": 0, "source": 1, "boundary": 2}.get(node.kind, 3)
            line_start = node.line_start or 0
            line_end = node.line_end or line_start
            window = max(0, line_end - line_start)
            return (kind_priority, window, line_start)

        best_node: TraceNode | None = None
        best_score: tuple[int, int, int] | None = None
        for node in trace_result.trace_chain or []:
            if not node.line_start or node.line_start <= 0:
                continue
            node_file = (node.file_path or "").replace("\\", "/").strip().lower().lstrip("./")
            if not node_file or node_file != candidate_file:
                continue
            # Symbol gate: when the candidate has a known symbol, only
            # accept nodes from the same symbol.  Crash stacks routinely
            # cross multiple functions in the same file at different
            # frames; without this gate the tightener tracks the wrong
            # function and the fixer prompt anchors at the wrong line.
            if candidate_symbol:
                node_symbol = SecurityOrchestrator._normalize_symbol(node.symbol)
                if node_symbol and node_symbol != candidate_symbol:
                    continue
            score = _node_score(node)
            if best_score is None or score < best_score:
                best_node = node
                best_score = score

        if best_node is None:
            return candidate

        new_symbol = candidate.symbol or best_node.symbol or ""
        new_line_start = best_node.line_start
        new_line_end = best_node.line_end or best_node.line_start
        if (
            candidate.line_start == new_line_start
            and (candidate.line_end or candidate.line_start) == new_line_end
            and candidate.symbol == new_symbol
        ):
            return candidate
        return candidate.model_copy(
            update={
                "line_start": new_line_start,
                "line_end": new_line_end,
                "symbol": new_symbol,
            }
        )

    @staticmethod
    def _normalize_symbol(symbol: str | None) -> str:
        """Canonicalise a function name for symbol-equality checks.

        Strips C++ scope qualifiers and operator parens, lowercases.
        ``"Foo::bar(int)"`` -> ``"bar"``.  Empty input yields ``""``.
        """
        if not symbol:
            return ""
        text = str(symbol).strip()
        if not text:
            return ""
        # Drop trailing argument list, if any.
        paren = text.find("(")
        if paren > 0:
            text = text[:paren]
        # Drop everything before the last ``::`` or ``.`` scope token.
        for sep in ("::", "."):
            idx = text.rfind(sep)
            if idx >= 0:
                text = text[idx + len(sep) :]
        return text.strip().lower()

    _PRECISE_LINE_WINDOW: int = 30
    """Max ``line_end - line_start`` distance considered already precise.

    Anything wider gets a chance to be tightened from a trace anchor.
    Tuned for typical function bodies (~5..30 lines) — we don't want to
    re-pin a candidate the trace stage already narrowed to the right
    function.
    """

    def _collect_backend_degradations(
        self,
        request: RunRequest,
        candidate_states: dict[str, CandidateState],
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str]] = set()

        def _add(items: list[dict[str, Any]]) -> None:
            for item in items:
                key = (
                    str(item.get("backend", "")),
                    str(item.get("operation", "")),
                    str(item.get("status", "")),
                    str(item.get("error", "")),
                )
                if key in seen:
                    continue
                seen.add(key)
                collected.append(dict(item))

        _add(list(request.metadata.get("backend_degradations", []) or []))
        for state in candidate_states.values():
            trace_meta = state.trace_result.metadata if state.trace_result is not None else {}
            _add(list(trace_meta.get("backend_degradations", []) or []))
        return collected

    def _backend_degradation_summaries(self, degradations: list[dict[str, Any]]) -> list[str]:
        summaries: list[str] = []
        for item in degradations:
            backend = str(item.get("backend", "backend"))
            operation = str(item.get("operation", "operation"))
            status = str(item.get("status", "error"))
            error = str(item.get("error", "")).strip()
            summary = f"{backend}/{operation} {status}"
            if error:
                summary += f": {error}"
            detail_parts = self._backend_degradation_detail_parts(item)
            if detail_parts:
                summary += f" ({', '.join(detail_parts)})"
            summaries.append(summary)
        return summaries

    def _backend_degradation_detail_parts(self, item: dict[str, Any]) -> list[str]:
        context = item.get("context")
        context_data = context if isinstance(context, dict) else {}
        detail_parts: list[str] = []
        for key in ("file_exists", "resolved_path", "requested_file_path"):
            value = item.get(key, context_data.get(key))
            if value in (None, "", []):
                continue
            detail_parts.append(f"{key}={value}")
        phase = str(item.get("phase", context_data.get("phase", "")) or "").strip()
        if phase:
            detail_parts.append(f"phase={phase}")
        detail = str(item.get("detail", context_data.get("detail", "")) or "").strip()
        if not detail:
            traceback_text = str(item.get("traceback", context_data.get("traceback", "")) or "").strip()
            if traceback_text:
                for line in reversed(traceback_text.splitlines()):
                    stripped = line.strip()
                    if stripped:
                        detail = stripped
                        break
        if not detail:
            excerpt = item.get("error_excerpt", context_data.get("error_excerpt", []))
            if isinstance(excerpt, list):
                for line in excerpt:
                    stripped = str(line or "").strip()
                    if stripped:
                        detail = stripped
                        break
        if detail:
            detail_parts.append(f"detail={detail[:160]}")
        return detail_parts

    def _compose_stop_reason(
        self,
        finish_args: dict[str, Any],
        final_report: FinalSecurityReport,
    ) -> str:
        base = str(finish_args.get("stop_reason") or finish_args.get("_loop_stop_reason") or "").strip()
        summaries = list(final_report.metadata.get("backend_degradation_summaries", []) or [])
        if not summaries:
            return base
        suffix = "Backend degradation limited investigation: " + "; ".join(summaries[:3])
        if base:
            return f"{base} {suffix}"
        return suffix

    def _should_retry_with_fallback(
        self,
        finish_args: dict[str, Any],
        final_report: FinalSecurityReport,
        candidate_states: dict[str, CandidateState],
    ) -> bool:
        if not candidate_states:
            return False
        degradation_count = int(final_report.metadata.get("backend_degradation_count", 0) or 0)
        if degradation_count <= 0:
            return False
        authoritative = [self._authoritative_status(state) for state in candidate_states.values()]
        if not authoritative or any(status in {"confirmed", "rejected"} for status in authoritative):
            return False
        if any(status != "need_more_context" for status in authoritative):
            return False
        loop_stop_reason = str(finish_args.get("_loop_stop_reason") or "").strip().lower()
        if loop_stop_reason in {"no_tool_calls", "llm_error", "malformed_response", "max_steps_exceeded"}:
            return True
        stop_reason = str(finish_args.get("stop_reason") or "").strip()
        return self._is_neutral_stop_reason(stop_reason)

    def _is_neutral_stop_reason(self, stop_reason: str) -> bool:
        if not stop_reason.strip():
            return True
        lowered = stop_reason.lower()
        blocking_markers = (
            "degrad",
            "error",
            "failed",
            "failure",
            "unavailable",
            "fallback",
            "backend",
            "joern",
            "mvs",
            "tool",
            "blocked",
        )
        return not any(marker in lowered for marker in blocking_markers)

    # ------------------------------------------------------------------
    # Fallback-only decision methods (not the primary policy layer)
    # ------------------------------------------------------------------

    def _fallback_select_trace_candidates(
        self, candidate_states: dict[str, CandidateState]
    ) -> list[str]:
        selected = []
        for cid, state in sorted(
            candidate_states.items(),
            key=lambda item: item[1].current_confidence or item[1].candidate.confidence,
            reverse=True,
        ):
            if state.status in {"rejected", "superseded"}:
                continue
            if state.trace_result is None or state.status in {"pending", "pending_recheck", "need_more_context"}:
                selected.append(cid)
        return selected[: min(self.retrieval_limit, 3)]

    def _fallback_select_verification_candidates(
        self, candidate_states: dict[str, CandidateState]
    ) -> list[str]:
        selected = []
        for cid, state in candidate_states.items():
            if state.status in {"rejected", "superseded"}:
                continue
            if state.trace_result is None:
                continue
            if state.last_verification_result is None or state.status in {
                "pending", "pending_recheck", "need_more_context"
            }:
                selected.append(cid)
        return selected[: self.retrieval_limit]

    def _fallback_should_continue(
        self,
        candidate_states: dict[str, CandidateState],
        iteration_count: int,
        max_iterations: int,
    ) -> bool:
        if iteration_count >= max_iterations:
            return False
        return any(state.status == "need_more_context" for state in candidate_states.values())

    def _fallback_followup_queries(
        self, candidate_states: dict[str, CandidateState]
    ) -> list[str]:
        queries = [q for state in candidate_states.values() for q in state.followup_queries]
        return list(dict.fromkeys(q for q in queries if q))

    def should_use_interprocedural_trace(
        self,
        candidate_id: str,
        candidate_states: dict[str, CandidateState],
        *,
        requested_scope: str,
    ) -> bool:
        if requested_scope != "inter_procedural":
            return False
        ranked = sorted(
            candidate_states.items(),
            key=lambda item: item[1].current_confidence or item[1].candidate.confidence,
            reverse=True,
        )
        for index, (cid, state) in enumerate(ranked):
            if cid != candidate_id:
                continue
            confidence = state.current_confidence or state.candidate.confidence
            return index < 2 and confidence >= 0.55
        return False


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

async def _noop_async(**kwargs: Any) -> str:
    return json.dumps(kwargs)


def _build_orchestrator_message(
    request: RunRequest,
    candidate_states: dict[str, CandidateState],
) -> str:
    lines = [
        f"Run mode: {request.run_mode}",
        f"Task: {request.task}",
        f"Vulnerability family: {request.intent.vulnerability_family}",
        f"Max iterations: {request.max_iterations}",
        f"Seed candidates: {len(request.seed_candidates)}",
        f"Current candidate states: {len(candidate_states)}",
    ]
    if candidate_states:
        lines.append("Existing candidates:")
        for cid, state in list(candidate_states.items())[:5]:
            lines.append(
                f"  {cid}: {state.candidate.file_path} status={state.status} "
                f"confidence={state.current_confidence:.2f}"
            )
    else:
        lines.append("No candidates yet — start with launch_retrieval.")
    lines.append(
        "\nUse the available tools to run retrieval, trace, and verification. "
        "Call build_final_report then _finish when the investigation is complete."
    )
    return "\n".join(lines)
