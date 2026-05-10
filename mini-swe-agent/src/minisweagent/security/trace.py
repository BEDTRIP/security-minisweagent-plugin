"""LLM-driven trace agent with heuristic fallback.

The trace flow now builds a deterministic Joern-first skeleton before
allowing the LLM to refine it. The LLM is responsible for selecting the
primary explainable chain, not for constructing the entire trace graph
from scratch.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from minisweagent.security.agent_tools.trace_tools import (
    TRACE_FINISH_SCHEMA,
    filter_sink_records,
    make_trace_tools,
)
from minisweagent.security.backends.joern_client import create_joern_client
from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
from minisweagent.security.llm_loop import run_agent_loop
from minisweagent.security.models import (
    CandidateArtifactRefs,
    CrashAnchor,
    TraceEdge,
    TraceNode,
    TraceRequest,
    TraceResult,
)
from minisweagent.security.prompts import TRACE_AGENT_PROMPT

logger = logging.getLogger("security.trace")
_TRACE_NO_TOOL_CALL_FALLBACK = {"_no_tool_calls": True}
_TRACE_LLM_ERROR_FALLBACK = {"summary": "LLM loop failed before completion."}
_TRACE_MAX_STEPS_FALLBACK = {"summary": "LLM loop exceeded max steps."}

# The trace subagent uses the heaviest mix of tools in the pipeline (dataflow_slice,
# trace_taint_flow, find_reachable_sinks, find_control_dependencies, find_error_paths,
# kg_query) plus add_trace_node + _finish.  Native CVEs frequently need ~4-6 steps of
# context gathering and 2-4 deep dataflow probes before any node can be recorded with
# confidence; max_steps=8 used to be exhausted before the LLM ever called add_trace_node
# (forcing skeleton-only/partial fallbacks downstream).  14 keeps us at parity with
# retrieval (12) / verification (10) while leaving slack for the deep tool calls.
_TRACE_MAX_STEPS = 20


class TraceSubagent:
    """LLM-driven path explorer.

    The LLM uses tools to read code, search symbol references, and identify
    source/sink/sanitizer nodes. It records each discovery via add_trace_node
    and concludes with _finish. Falls back to HeuristicTraceBackend when the
    LLM is unavailable.
    """

    def __init__(
        self,
        *,
        model_name: str = "",
        retrieval_backend: RetrievalBackend | None = None,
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
    ) -> None:
        self.model_name = model_name
        self.joern_enabled = joern_enabled
        self.joern_mode = joern_mode
        self.execution_env = execution_env
        self.joern_container_runtime_path = joern_container_runtime_path
        self.joern_container_cache_path = joern_container_cache_path
        self.joern_bootstrap_timeout = joern_bootstrap_timeout
        self.joern_query_timeout = joern_query_timeout
        self._joern_client: Any = None
        self.backend = HeuristicTraceBackend(execution_env=execution_env)
        self.retrieval_backend = retrieval_backend or RetrievalBackend(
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

    async def run(self, request: TraceRequest) -> TraceResult:
        """Run trace reconstruction — LLM-driven with heuristic fallback."""
        self.backend.set_project_root(Path(request.project_root))
        logger.info(
            "trace: start candidate_id=%s file=%s model=%s",
            request.candidate_id,
            request.candidate.file_path,
            self.model_name or "(none → fallback)",
        )
        result = await self._llm_run(request)
        if result is not None:
            logger.info(
                "trace: complete candidate_id=%s status=%s nodes=%d",
                request.candidate_id,
                result.trace_status,
                len(result.trace_nodes),
            )
            return result
        logger.info("LLM trace unavailable; using heuristic fallback")
        result = self._fallback_run(request)
        logger.info(
            "trace: complete (heuristic) candidate_id=%s status=%s nodes=%d",
            request.candidate_id,
            result.trace_status,
            len(result.trace_nodes),
        )
        return result

    # ------------------------------------------------------------------
    # LLM-driven path
    # ------------------------------------------------------------------

    async def _llm_run(self, request: TraceRequest) -> TraceResult | None:
        """Attempt an LLM-driven trace. Returns None on failure."""
        if not self.model_name:
            return None

        project_root = Path(request.project_root)
        joern_client = self._get_joern_client(project_root)
        self.backend.joern_client = joern_client
        backend_degradations: list[dict[str, Any]] = []
        skeleton_nodes, trace_subjects = await self._build_deterministic_skeleton(
            request, project_root, joern_client, backend_degradations
        )
        joern_terminal_failure = any(_is_terminal_joern_failure(item) for item in backend_degradations)
        if joern_terminal_failure:
            self.backend.joern_client = None
            joern_client = None
        gathered_nodes: list[TraceNode] = list(skeleton_nodes)
        skeleton_count = len(skeleton_nodes)

        tools = make_trace_tools(
            backend=self.backend,
            retrieval_backend=self.retrieval_backend,
            joern_client=joern_client,
            request=request,
            project_root=project_root,
            gathered_nodes=gathered_nodes,
            tool_profile="refinement",
            degradation_notices=backend_degradations,
        )
        tools.append((TRACE_FINISH_SCHEMA, _noop_async))

        joern_capabilities = _resolve_joern_capabilities(joern_client, backend_degradations)
        initial_message = _build_trace_message(
            request,
            skeleton_nodes,
            trace_subjects,
            joern_capabilities=joern_capabilities,
        )

        finish_args = await run_agent_loop(
            system_prompt=TRACE_AGENT_PROMPT,
            tools=tools,
            initial_message=initial_message,
            model_name=self.model_name,
            max_steps=_TRACE_MAX_STEPS,
            loop_name=f"security.trace:{request.candidate_id}",
            no_tool_call_retry_limit=1,
            no_tool_call_reminder=(
                "A deterministic Joern/tree-sitter skeleton is already available. "
                "Either call a targeted refinement tool for the primary chain or call "
                "_finish with your trace assessment."
            ),
            no_tool_call_fallback=_TRACE_NO_TOOL_CALL_FALLBACK,
            llm_error_fallback=_TRACE_LLM_ERROR_FALLBACK,
            max_steps_fallback=_TRACE_MAX_STEPS_FALLBACK,
        )

        fa = finish_args or {}
        if (finish_args is None or fa.get("_loop_stop_reason")) and not gathered_nodes:
            return None

        if not gathered_nodes:
            content = self.backend.read_file(project_root / request.candidate.file_path)
            anchor = self.backend.build_anchor(request, content)
            gathered_nodes = [anchor]

        # Snapshot LLM-added nodes (everything beyond the deterministic skeleton)
        # so we can later check whether the LLM actually inspected the crash
        # site source — independent of the merge pass that may dedupe entries.
        llm_added_nodes = list(gathered_nodes[skeleton_count:])
        crash_site_evidence_ok = _has_crash_site_evidence(
            llm_added_nodes,
            request.crash_anchors,
            project_root=project_root,
            backend=self.backend,
            skeleton_nodes=skeleton_nodes,
        )

        all_nodes = self.backend.merge_nodes(gathered_nodes)
        source_nodes = [n for n in all_nodes if n.kind == "source"]
        sink_nodes = [n for n in all_nodes if n.kind == "sink"]
        protection_nodes = [n for n in all_nodes if n.kind in {"sanitizer", "validator"}]
        edges = self.backend.connect_nodes(all_nodes)
        risk_notes = {n.node_id: self.backend.risk_note(n) for n in all_nodes if self.backend.risk_note(n)}

        # Prefer LLM's judgment; fall back to heuristic computation.
        trace_status = fa.get("trace_status") or self.backend.trace_status(source_nodes, sink_nodes, edges)
        skeleton_only = len(gathered_nodes) == len(skeleton_nodes)
        if skeleton_only:
            # When the LLM never recorded its own trace nodes the skeleton
            # cannot be promoted to "complete"; verification should at most see
            # a partial trace so it does not auto-confirm skeleton-only signals.
            if trace_status == "complete":
                trace_status = "partial"
        trace_confidence = _parse_float(fa.get("trace_confidence"), default=None)
        if trace_confidence is None:
            trace_confidence = self.backend.trace_confidence(
                trace_status, source_nodes, sink_nodes, protection_nodes, request
            )
        if skeleton_only:
            # Even an LLM-supplied confidence must be discounted when no
            # explicit add_trace_node calls were made — the skeleton on its own
            # is heuristic only.
            trace_confidence = min(trace_confidence, 0.30)

        missing_links: list[str] = fa.get("missing_links") or self.backend.missing_links(
            source_nodes, sink_nodes, protection_nodes, edges
        )
        missing_links = list(dict.fromkeys([*missing_links, *_format_backend_degradation_links(backend_degradations)]))

        # Crash-site source must be actually inspected.  When crash anchors
        # exist but no LLM-added node carries the literal source statement
        # near them, the trace is incomplete regardless of what the LLM
        # claimed: cap status to ``partial`` and confidence to 0.40 so
        # downstream verification cannot auto-confirm.
        if request.crash_anchors and not crash_site_evidence_ok:
            if trace_status == "complete":
                trace_status = "partial"
            trace_confidence = min(trace_confidence, 0.40)
            if "crash_site_source_unread" not in missing_links:
                missing_links.insert(0, "crash_site_source_unread")
        followup_queries: list[str] = fa.get("followup_queries") or self.backend.followup_queries(
            missing_links, _extract_subjects(request)
        )
        refined_candidate = self.backend.refined_candidate(request.candidate, all_nodes)
        artifact_refs = CandidateArtifactRefs(
            trace_refs=[f"trace:{request.candidate_id}"],
            rag_hit_refs=[h.location_key for h in request.candidate_rag_hits[:5]],
            alert_refs=[f.location_key for f in request.candidate_alerts[:5]],
        )

        return TraceResult(
            candidate_id=request.candidate_id,
            trace_status=trace_status,
            trace_confidence=trace_confidence,
            trace_chain=all_nodes,
            trace_nodes=all_nodes,
            trace_edges=edges,
            source_nodes=source_nodes,
            sink_nodes=sink_nodes,
            protection_nodes=protection_nodes,
            risk_notes_by_node=risk_notes,
            missing_links=missing_links,
            followup_trace_queries=followup_queries,
            refined_candidate=refined_candidate,
            artifact_refs=artifact_refs,
            metadata={
                "candidate_path": request.candidate.file_path,
                "llm_driven": True,
                "llm_summary": fa.get("summary", ""),
                "llm_no_tool_calls": bool(fa.get("_no_tool_calls")),
                "llm_stop_reason": fa.get("_loop_stop_reason", ""),
                "joern_enabled": bool(joern_client),
                "skeleton_built": True,
                "skeleton_node_count": len(skeleton_nodes),
                "skeleton_only": len(gathered_nodes) == len(skeleton_nodes),
                "trace_subjects": trace_subjects,
                "backend_degradations": backend_degradations,
                "crash_anchors": _crash_anchors_to_dicts(request.crash_anchors),
                "crash_site_evidence_ok": crash_site_evidence_ok,
            },
        )

    async def _build_deterministic_skeleton(
        self,
        request: TraceRequest,
        project_root: Path,
        joern_client: Any,
        backend_degradations: list[dict[str, Any]],
    ) -> tuple[list[TraceNode], list[str]]:
        content = self.backend.read_file(project_root / request.candidate.file_path)
        anchor = self.backend.build_anchor(request, content)
        trace_subjects = self.backend.extract_trace_subjects(anchor, request)
        nodes: list[TraceNode] = [anchor]
        nodes.extend(self._nodes_from_crash_anchors(request))
        nodes.extend(
            await self._build_joern_skeleton(
                request,
                project_root,
                trace_subjects,
                joern_client,
                backend_degradations,
            )
        )
        nodes.extend(self._build_structural_skeleton(request, project_root, trace_subjects))
        nodes.extend(await self._build_graph_skeleton(request, project_root, trace_subjects))
        return self.backend.merge_nodes(nodes), trace_subjects

    def _nodes_from_crash_anchors(self, request: TraceRequest) -> list[TraceNode]:
        """Materialise crash-site anchors as observation sinks in the skeleton.

        Anchors come from sanitizer / stack-trace dumps and pinpoint the line
        that triggered the bug.  They are excellent sink seeds for the LLM
        even when Joern's heuristics fail to recover them.

        We also try to load a small source window around the anchor line and
        attach it to ``code_context``.  This gives the verification stage the
        actual dereferenced statement even when the (often nano-class) trace
        LLM never opens the file itself, which previously caused the verifier
        to repeatedly reject confirmations with ``crash_site_source_unread``.
        """
        nodes: list[TraceNode] = []
        project_root = Path(request.project_root)
        for anchor in request.crash_anchors:
            file_path = (anchor.file_path or "").strip()
            if not file_path:
                continue
            summary = (
                f"Crash anchor {file_path}:{anchor.line}"
                + (f":{anchor.column}" if anchor.column is not None else "")
                + (f" in {anchor.symbol}" if anchor.symbol else "")
            )
            source_window, resolved_path = self._read_anchor_source_window(project_root, anchor)
            if source_window:
                anchor_label = resolved_path or file_path
                code_context = (
                    f"{summary}\n"
                    f"--- source ({anchor_label}:{anchor.line}) +/-5 ---\n"
                    f"{source_window}"
                )
                if anchor.raw:
                    code_context = f"{code_context}\n--- ASAN frame ---\n{anchor.raw}"
            else:
                code_context = anchor.raw or summary
            nodes.append(
                self.backend.build_observation_node(
                    request.candidate_id,
                    file_path=file_path,
                    summary=summary,
                    line_start=anchor.line,
                    line_end=anchor.line,
                    symbol=anchor.symbol or "",
                    code_context=code_context,
                    kind="sink",
                    node_type="crash_anchor",
                    metadata={
                        "source": anchor.source or "asan",
                        "frame": anchor.frame,
                        "severity": anchor.severity,
                        "crash_site_source_autofilled": bool(source_window),
                        "crash_site_resolved_path": resolved_path or "",
                    },
                )
            )
        return nodes

    def _read_anchor_source_window(
        self, project_root: Path, anchor: CrashAnchor
    ) -> tuple[str, str]:
        """Best-effort load of source code around a crash-site anchor line.

        Returns ``(window, resolved_relative_path)``.  ``window`` is an empty
        string on any failure; ``resolved_relative_path`` records which path
        actually resolved (useful for downstream display/dedup).

        ASAN frames carry paths in two flavours:

        - relative inside the project (``src/njs_vmcode.c``) — works directly.
        - absolute build-machine paths (``/home/.../src/njs_vmcode.c``) — we
          probe progressively shorter trailing path suffixes until we find a
          file under ``project_root``.

        The function never raises; failures degrade silently to ``("", "")``.
        """
        if anchor.line is None or anchor.line <= 0:
            return "", ""
        raw_path = (anchor.file_path or "").strip()
        if not raw_path:
            return "", ""
        normalised = raw_path.replace("\\", "/")
        parts = [segment for segment in normalised.split("/") if segment]
        if not parts:
            return "", ""

        # Build candidate suffixes longest-first so we prefer the most specific
        # match.  ``src/njs/src/njs_vmcode.c`` should beat the bare basename
        # ``njs_vmcode.c`` when both exist under the project root.
        candidates: list[str] = []
        max_depth = min(len(parts), 6)
        for cut in range(max_depth, 0, -1):
            suffix = "/".join(parts[-cut:])
            if suffix and suffix not in candidates:
                candidates.append(suffix)

        for candidate in candidates:
            try:
                window = self.backend.read_file_window(
                    project_root,
                    candidate,
                    line_start=anchor.line,
                    line_end=anchor.line,
                    radius=5,
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug(
                    "trace: read_file_window failed for crash anchor %s: %s",
                    candidate,
                    exc,
                )
                continue
            if window and window.strip():
                return window, candidate
        return "", ""

    async def _build_joern_skeleton(
        self,
        request: TraceRequest,
        project_root: Path,
        trace_subjects: list[str],
        joern_client: Any,
        backend_degradations: list[dict[str, Any]],
    ) -> list[TraceNode]:
        if joern_client is None:
            return []

        nodes: list[TraceNode] = []
        symbol_hint = request.candidate.symbol or (trace_subjects[0] if trace_subjects else "")
        kwargs = {
            "file_path": request.candidate.file_path,
            "line_start": request.candidate.line_start,
            "line_end": request.candidate.line_end,
        }
        dataflow = await self.backend.dataflow_slice(
            project_root,
            symbol=symbol_hint,
            direction="both",
            depth=4,
            **kwargs,
        )
        _remember_backend_degradation(backend_degradations, "dataflow_slice", dataflow)
        if _is_terminal_joern_failure(dataflow):
            return nodes
        nodes.extend(
            self._nodes_from_records(
                request,
                dataflow.get("results", []),
                fallback_file=request.candidate.file_path,
                fallback_symbol=symbol_hint,
                default_kind="transform",
                node_type="joern_slice",
            )
        )

        control = await self.backend.find_control_dependencies(
            project_root,
            file_path=request.candidate.file_path,
            symbol=symbol_hint,
            line_start=request.candidate.line_start,
            line_end=request.candidate.line_end,
            limit=8,
        )
        _remember_backend_degradation(backend_degradations, "find_control_dependencies", control)
        if _is_terminal_joern_failure(control):
            return nodes
        nodes.extend(
            self._nodes_from_records(
                request,
                control.get("results", []),
                fallback_file=request.candidate.file_path,
                fallback_symbol=symbol_hint,
                default_kind="validator",
                node_type="joern_guard",
            )
        )

        if request.trace_scope == "inter_procedural" or request.intent.vulnerability_family == "native_cve":
            taint = await self.backend.trace_taint_flow(
                project_root,
                source_symbol=symbol_hint,
                sink_symbol=request.candidate.symbol,
                depth=4,
                **kwargs,
            )
            _remember_backend_degradation(backend_degradations, "trace_taint_flow", taint)
            if _is_terminal_joern_failure(taint):
                return nodes
            nodes.extend(
                self._nodes_from_joern_paths(
                    request,
                    taint.get("paths", []),
                    fallback_file=request.candidate.file_path,
                )
            )
            errors = await self.backend.find_error_paths(
                project_root,
                file_path=request.candidate.file_path,
                symbol=symbol_hint,
                line_start=request.candidate.line_start,
                line_end=request.candidate.line_end,
                limit=8,
            )
            _remember_backend_degradation(backend_degradations, "find_error_paths", errors)
            if _is_terminal_joern_failure(errors):
                return nodes
            nodes.extend(
                self._nodes_from_records(
                    request,
                    errors.get("results", []),
                    fallback_file=request.candidate.file_path,
                    fallback_symbol=symbol_hint,
                    default_kind="boundary",
                    node_type="joern_error",
                )
            )

        if not any(node.kind == "sink" for node in nodes):
            reachable = await self.backend.find_reachable_sinks(
                project_root,
                symbol=symbol_hint,
                file_path=request.candidate.file_path,
                line_start=request.candidate.line_start,
                line_end=request.candidate.line_end,
                limit=8,
            )
            _remember_backend_degradation(backend_degradations, "find_reachable_sinks", reachable)
            if _is_terminal_joern_failure(reachable):
                return nodes
            relevant_sinks = filter_sink_records(
                list(reachable.get("results", []) or []),
                candidate_file=request.candidate.file_path,
                vulnerability_family=request.intent.vulnerability_family,
            )
            nodes.extend(
                self._nodes_from_records(
                    request,
                    relevant_sinks,
                    fallback_file=request.candidate.file_path,
                    fallback_symbol=symbol_hint,
                    default_kind="sink",
                    node_type="joern_sink",
                )
            )

        return nodes

    def _build_structural_skeleton(
        self,
        request: TraceRequest,
        project_root: Path,
        trace_subjects: list[str],
    ) -> list[TraceNode]:
        nodes: list[TraceNode] = []
        enclosing = self.backend.read_enclosing_symbol(
            project_root,
            request.candidate.file_path,
            line_start=request.candidate.line_start,
            line_end=request.candidate.line_end,
        )
        enclosing_code = str(enclosing.get("code") or "")
        if enclosing_code:
            nodes.append(
                self.backend.build_observation_node(
                    request.candidate_id,
                    file_path=request.candidate.file_path,
                    summary=(enclosing_code.splitlines()[0] if enclosing_code.splitlines() else "enclosing symbol"),
                    line_start=enclosing.get("line_start"),
                    line_end=enclosing.get("line_end"),
                    symbol=request.candidate.symbol,
                    code_context=enclosing_code,
                    kind="transform",
                    node_type="enclosing",
                    metadata={"backend": enclosing.get("backend", "tree_sitter")},
                )
            )

        for subject in trace_subjects[:3]:
            definition = self.backend.find_definition(
                project_root,
                subject,
                file_hint=request.candidate.file_path,
            )
            if not definition:
                continue
            nodes.append(
                self.backend.build_observation_node(
                    request.candidate_id,
                    file_path=str(definition.get("file") or request.candidate.file_path),
                    summary=(str(definition.get("node_type") or "definition") + f" for {subject}"),
                    line_start=definition.get("line_start"),
                    line_end=definition.get("line_end"),
                    symbol=subject,
                    code_context=str(definition.get("code") or ""),
                    kind="transform",
                    node_type="definition",
                    metadata={"backend": definition.get("backend", "tree_sitter")},
                )
            )

        guard_symbol = request.candidate.symbol or (trace_subjects[0] if trace_subjects else "")
        if guard_symbol:
            guards = self.backend.trace_condition_guards(
                project_root,
                request.candidate.file_path,
                guard_symbol,
                line_start=request.candidate.line_start,
                line_end=request.candidate.line_end,
                max_results=8,
            )
            nodes.extend(
                self._nodes_from_records(
                    request,
                    guards,
                    fallback_file=request.candidate.file_path,
                    fallback_symbol=guard_symbol,
                    default_kind="validator",
                    node_type="guard",
                )
            )
        return nodes

    async def _build_graph_skeleton(
        self,
        request: TraceRequest,
        project_root: Path,
        trace_subjects: list[str],
    ) -> list[TraceNode]:
        nodes: list[TraceNode] = []
        symbol_hint = request.candidate.symbol or (trace_subjects[0] if trace_subjects else "")
        if not symbol_hint:
            return nodes

        try:
            client = self.retrieval_backend._get_mvs_client(project_root)
            flow = await client.trace_execution_flow(
                entry_point=symbol_hint,
                depth=min(max(request.max_trace_hops, 2), 4),
                direction="both",
            )
        except Exception:
            flow = {}
        nodes.extend(self._nodes_from_execution_flow(request, flow, fallback_file=request.candidate.file_path))

        if not nodes:
            for relationship, default_kind in (("called_by", "boundary"), ("calls", "transform")):
                try:
                    result = await self.retrieval_backend.kg_query(
                        symbol_hint,
                        project_root,
                        relationship=relationship,
                        limit=6,
                    )
                except Exception:
                    continue
                nodes.extend(
                    self._nodes_from_records(
                        request,
                        result.get("results", []),
                        fallback_file=request.candidate.file_path,
                        fallback_symbol=symbol_hint,
                        default_kind=default_kind,
                        node_type=f"kg_{relationship}",
                    )
                )

        if not nodes:
            nodes.extend(
                self._nodes_from_records(
                    request,
                    self.backend.find_callers(project_root, symbol_hint, max_results=6),
                    fallback_file=request.candidate.file_path,
                    fallback_symbol=symbol_hint,
                    default_kind="boundary",
                    node_type="caller",
                )
            )
            if request.candidate.line_start and request.candidate.line_end:
                nodes.extend(
                    self._nodes_from_records(
                        request,
                        self.backend.find_callees(
                            project_root,
                            request.candidate.file_path,
                            request.candidate.line_start,
                            request.candidate.line_end,
                        ),
                        fallback_file=request.candidate.file_path,
                        fallback_symbol=symbol_hint,
                        default_kind="transform",
                        node_type="callee",
                    )
                )
        return nodes

    def _nodes_from_records(
        self,
        request: TraceRequest,
        records: list[dict[str, Any]],
        *,
        fallback_file: str,
        fallback_symbol: str,
        default_kind: str,
        node_type: str,
    ) -> list[TraceNode]:
        nodes: list[TraceNode] = []
        for record in records:
            file_path = str(record.get("file") or fallback_file)
            line_start = _as_int(
                record.get("line")
                or record.get("line_start")
                or record.get("lineNumber")
                or record.get("source_line")
                or record.get("sink_line")
            )
            line_end = _as_int(record.get("line_end")) or line_start
            summary = str(
                record.get("summary")
                or record.get("code")
                or record.get("text")
                or record.get("label")
                or record.get("name")
                or record.get("id")
                or node_type
            )
            code_context = str(record.get("code") or record.get("text") or summary)
            symbol = str(record.get("name") or record.get("symbol") or fallback_symbol or "")
            nodes.append(
                self.backend.build_observation_node(
                    request.candidate_id,
                    file_path=file_path,
                    summary=summary,
                    line_start=line_start,
                    line_end=line_end,
                    symbol=symbol,
                    code_context=code_context,
                    kind=None if default_kind == "transform" else default_kind,
                    node_type=node_type,
                    metadata={"raw_record": record},
                )
            )
        return nodes

    def _nodes_from_joern_paths(
        self,
        request: TraceRequest,
        paths: list[dict[str, Any]],
        *,
        fallback_file: str,
    ) -> list[TraceNode]:
        nodes: list[TraceNode] = []
        for idx, path in enumerate(paths):
            source = str(path.get("source") or "").strip()
            sink = str(path.get("sink") or "").strip()
            if source:
                nodes.append(
                    self.backend.build_observation_node(
                        request.candidate_id,
                        file_path=fallback_file,
                        summary=source,
                        line_start=_as_int(path.get("source_line")),
                        line_end=_as_int(path.get("source_line")),
                        code_context=source,
                        kind="source",
                        node_type=f"joern_path_source_{idx}",
                        metadata={"raw_path": path},
                    )
                )
            if sink:
                nodes.append(
                    self.backend.build_observation_node(
                        request.candidate_id,
                        file_path=fallback_file,
                        summary=sink,
                        line_start=_as_int(path.get("sink_line")),
                        line_end=_as_int(path.get("sink_line")),
                        code_context=sink,
                        kind="sink",
                        node_type=f"joern_path_sink_{idx}",
                        metadata={"raw_path": path},
                    )
                )
        return nodes

    def _nodes_from_execution_flow(
        self,
        request: TraceRequest,
        flow: dict[str, Any],
        *,
        fallback_file: str,
    ) -> list[TraceNode]:
        records = list(flow.get("nodes", []) or [])
        if flow.get("entry"):
            records = [flow["entry"], *records]
        return self._nodes_from_records(
            request,
            records,
            fallback_file=fallback_file,
            fallback_symbol=request.candidate.symbol,
            default_kind="boundary",
            node_type="exec_flow",
        )

    # ------------------------------------------------------------------
    # Heuristic fallback (original logic via backend)
    # ------------------------------------------------------------------

    def _fallback_run(self, request: TraceRequest) -> TraceResult:
        """Full heuristic trace — original TraceSubagent behaviour."""
        self.backend.joern_client = self._get_joern_client(Path(request.project_root))
        return self.backend.build_trace(request)

    def _get_joern_client(self, project_root: Path) -> Any:
        if not self.joern_enabled:
            return None
        if self._joern_client is not None and getattr(self._joern_client, "project_root", None) == project_root:
            return self._joern_client
        self._joern_client = create_joern_client(
            project_root,
            joern_mode=self.joern_mode,
            execution_env=self.execution_env,
            container_runtime_path=self.joern_container_runtime_path,
            container_cache_path=self.joern_container_cache_path,
            bootstrap_timeout=self.joern_bootstrap_timeout,
            query_timeout=self.joern_query_timeout,
        )
        return self._joern_client

    # ------------------------------------------------------------------
    # Fallback helpers (kept for reference; not the primary decision layer)
    # ------------------------------------------------------------------

    def _fallback_collect_local_nodes(
        self,
        content: str,
        request: TraceRequest,
        anchor: TraceNode,
        trace_subjects: list[str],
    ) -> list[TraceNode]:
        return self.backend.collect_local_nodes(content, request, anchor, trace_subjects)

    def _fallback_expand_interprocedural(
        self,
        project_root: Path,
        trace_subjects: list[str],
        request: TraceRequest,
        local_nodes: list[TraceNode],
    ) -> list[TraceNode]:
        return self.backend.expand_interprocedural(project_root, trace_subjects, request, local_nodes)

    def _fallback_trace_status(
        self,
        source_nodes: list[TraceNode],
        sink_nodes: list[TraceNode],
        edges: list[TraceEdge],
    ) -> str:
        return self.backend.trace_status(source_nodes, sink_nodes, edges)

    def _fallback_trace_confidence(
        self,
        trace_status: str,
        source_nodes: list[TraceNode],
        sink_nodes: list[TraceNode],
        protection_nodes: list[TraceNode],
        request: TraceRequest,
    ) -> float:
        return self.backend.trace_confidence(
            trace_status, source_nodes, sink_nodes, protection_nodes, request
        )


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

async def _noop_async(**kwargs: Any) -> str:
    return json.dumps(kwargs)


def _format_backend_degradation_links(notices: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    seen: set[str] = set()
    for notice in notices:
        backend = str(notice.get("backend", "backend"))
        operation = str(notice.get("operation", "operation"))
        status = str(notice.get("status", "error"))
        error = str(notice.get("error", "")).strip()
        line = f"{backend} {operation} degraded ({status})"
        phase = str(notice.get("phase", "")).strip()
        if phase:
            line += f" [{phase}]"
        if error:
            line += f": {error}"
        if line not in seen:
            seen.add(line)
            lines.append(line)
    return lines


def _is_terminal_joern_failure(payload: dict[str, Any]) -> bool:
    if str(payload.get("backend", "joern")) != "joern":
        return False
    error_kind = str(payload.get("error_kind", "")).strip()
    if error_kind == "dataflow_unavailable":
        return False
    if error_kind == "overlay_failure":
        return not bool(payload.get("joern_structural_ok", False))
    if error_kind in {"query_failure", "missing_payload", "command_failed"}:
        return False
    status = str(payload.get("status", "")).strip()
    if status in {"unavailable", "timeout"}:
        return True
    if error_kind in {"parse_failure", "cpg_load_failure"}:
        return True
    error = str(payload.get("error", "")).strip()
    if not error:
        return False
    if payload.get("ok", True) and status not in {"degraded", "error"}:
        return False
    return status in {"degraded", "error", "unavailable"} or not bool(payload.get("ok", False))


def _remember_backend_degradation(
    notices: list[dict[str, Any]],
    operation: str,
    payload: dict[str, Any],
) -> None:
    status = str(payload.get("status", ""))
    if status == "ready" and not str(payload.get("error", "")).strip():
        return
    if payload.get("ok", True) and not payload.get("error") and status not in {"degraded", "unavailable"}:
        return
    notice = {
        "backend": str(payload.get("backend", "joern")),
        "operation": operation,
        "ok": bool(payload.get("ok", False)),
        "status": status or ("error" if payload.get("error") else "ready"),
        "error": str(payload.get("error", "")),
        "error_kind": str(payload.get("error_kind", "")),
        "phase": str(payload.get("phase") or payload.get("health_phase") or ""),
        "detail": str(payload.get("detail", ""))[:240],
        "error_excerpt": list(payload.get("error_excerpt", []) or [])[:3],
        "fallback_used": bool(payload.get("fallback_used", False)),
    }
    key = (notice["backend"], notice["operation"], notice["status"], notice["error"])
    existing = {
        (
            str(item.get("backend", "")),
            str(item.get("operation", "")),
            str(item.get("status", "")),
            str(item.get("error", "")),
        )
        for item in notices
    }
    if key not in existing:
        notices.append(notice)


def _parse_float(value: Any, *, default: float | None) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _extract_subjects(request: TraceRequest) -> list[str]:
    subjects = []
    if request.candidate.symbol:
        subjects.append(request.candidate.symbol)
    return subjects


def _resolve_joern_capabilities(
    joern_client: Any, backend_degradations: list[dict[str, Any]]
) -> dict[str, Any]:
    """Best-effort summary of Joern's per-project capabilities for the prompt.

    Reads the live ``_index_status`` if available so we always see the latest
    self-healed flags (overlay query failures may demote ``dataflow_ok`` after
    bootstrap), then falls back to scanning the gathered backend degradation
    notices for terminal/overlay markers.
    """
    capabilities: dict[str, Any] = {
        "available": joern_client is not None,
        "structural_ok": False,
        "dataflow_ok": False,
        "load_mode": "",
        "terminal": False,
        "summary_error": "",
    }
    if joern_client is None:
        capabilities["terminal"] = True
        return capabilities
    raw_index = getattr(joern_client, "_index_status", None)
    # Be defensive: in unit tests this can be a Mock that returns awaitable
    # objects for ``.get(...)``; we only trust real dict-like payloads.
    index_status: dict[str, Any] = raw_index if isinstance(raw_index, dict) else {}
    capabilities["structural_ok"] = bool(index_status.get("joern_structural_ok", True))
    capabilities["dataflow_ok"] = bool(index_status.get("joern_dataflow_ok", True))
    capabilities["load_mode"] = str(index_status.get("joern_load_mode", "") or "")
    if index_status.get("error_kind") == "overlay_failure":
        capabilities["dataflow_ok"] = False
        capabilities["summary_error"] = str(index_status.get("error", "") or "")
    for notice in backend_degradations or []:
        if str(notice.get("backend", "joern")).lower() != "joern":
            continue
        if notice.get("error_kind") in {"overlay_failure", "dataflow_unavailable"}:
            capabilities["dataflow_ok"] = False
        if not capabilities["summary_error"] and notice.get("error"):
            capabilities["summary_error"] = str(notice.get("error"))
    if capabilities.get("structural_ok") is False and capabilities.get("dataflow_ok") is False:
        capabilities["terminal"] = True
    return capabilities


def _build_trace_message(
    request: TraceRequest,
    skeleton_nodes: list[TraceNode],
    trace_subjects: list[str],
    *,
    joern_capabilities: dict[str, Any] | None = None,
) -> str:
    lines = [
        f"Candidate ID: {request.candidate_id}",
        f"File: {request.candidate.file_path}",
        f"Symbol: {request.candidate.symbol or '(unknown)'}",
        f"Line range: {request.candidate.line_start}–{request.candidate.line_end}",
        f"Vulnerability family: {request.intent.vulnerability_family}",
        f"Task: {request.task}",
        f"SAST alerts for this candidate: {len(request.candidate_alerts)}",
        f"RAG hits for this candidate: {len(request.candidate_rag_hits)}",
        f"Deterministic skeleton nodes: {len(skeleton_nodes)}",
    ]
    if request.crash_anchors:
        lines.append(
            f"Crash-site anchors ({len(request.crash_anchors)}; treat as primary sink "
            "evidence — call read_enclosing_symbol or trace_taint_flow with these "
            "lines/symbols first):"
        )
        for anchor in request.crash_anchors[:6]:
            location = f"{anchor.file_path}:{anchor.line}"
            if anchor.column is not None:
                location += f":{anchor.column}"
            symbol = f" in {anchor.symbol}" if anchor.symbol else ""
            frame = f" #frame{anchor.frame}" if anchor.frame is not None else ""
            severity = f" [{anchor.severity}]" if anchor.severity else ""
            lines.append(f"- {location}{symbol}{frame}{severity}")
    if trace_subjects:
        lines.append("Trace subjects: " + ", ".join(trace_subjects[:5]))
    if request.previous_trace:
        lines.append(f"Previous trace status: {request.previous_trace.trace_status}")
        if request.previous_trace.missing_links:
            lines.append("Previous missing links: " + "; ".join(request.previous_trace.missing_links))
    if skeleton_nodes:
        lines.append("Current skeleton observations:")
        for node in skeleton_nodes[:8]:
            location = f"{node.file_path}:{node.line_start}" if node.line_start else node.file_path
            lines.append(f"- {node.kind} {location} :: {node.summary}")
    lines.append(
        "\nA deterministic Joern-first skeleton has already been built. Your job is to pick the "
        "primary explainable chain from this skeleton, use only targeted Joern/tree-sitter or "
        "graph refinement if needed, and then call _finish with your trace assessment."
    )
    lines.append(
        "Reminder: before _finish, call add_trace_node at least once with kind=source and once "
        "with kind=sink (use the crash-site anchors above as the sink when they are available). "
        "Skeleton-only traces are reported as broken even if the heuristic skeleton looks rich."
    )
    if request.crash_anchors:
        lines.append(
            "MANDATORY crash-site evidence: at least one of the add_trace_node calls "
            "above must target the crash-site file:line (±5 lines) AND its `code_context` "
            "must contain the actual source statement at that line — read the file with "
            "read_enclosing_symbol or read_file before recording. A node whose "
            "code_context only restates the sanitizer summary (e.g. \"Crash anchor "
            "vmcode.c:802\") does NOT count. Without this evidence the trace is capped "
            "at partial / confidence ≤ 0.40 and verification cannot auto-confirm."
        )
    capabilities = joern_capabilities or {}
    dataflow_ok = capabilities.get("dataflow_ok", True)
    structural_ok = capabilities.get("structural_ok", True)
    terminal = capabilities.get("terminal", False)
    if not capabilities.get("available", True) or terminal or not dataflow_ok:
        # Surface the verdict explicitly so the trace LLM does not waste budget
        # on Joern dataflow tools that will return ``dataflow_unavailable``.
        # We also list the specific MVS / tree-sitter helpers that DO work in
        # this degraded mode, in priority order.
        banner_lines = ["DEGRADED ANALYSIS NOTICE — read this before refining:"]
        if terminal or not capabilities.get("available", True):
            banner_lines.append(
                "* Joern is fully unavailable for this project (overlays + structural "
                "queries failed). Treat it as offline: do NOT call dataflow_slice, "
                "trace_taint_flow, find_reachable_sinks, find_control_dependencies, "
                "or find_error_paths — they will return immediately as unavailable."
            )
        elif not dataflow_ok and structural_ok:
            banner_lines.append(
                "* Joern's default dataflow overlays (ReachingDef / OssDataFlow) failed "
                "for this project (e.g. mruby's RUBYSRC frontend / "
                "MethodParameterOut bug). Structural Joern queries on the CPG still "
                "work, but dataflow tools (dataflow_slice, trace_taint_flow, "
                "find_reachable_sinks, find_error_paths, find_control_dependencies) "
                "will return ``error_kind=dataflow_unavailable`` — do NOT keep "
                "retrying them; they cannot recover."
            )
        elif not dataflow_ok:
            banner_lines.append(
                "* Joern dataflow analysis is unavailable for this project; "
                "structural queries may also be unreliable."
            )
        if capabilities.get("summary_error"):
            banner_lines.append(f"* Joern verdict: {capabilities['summary_error'][:240]}")
        banner_lines.append(
            "* For dataflow / cross-procedural reasoning use these MVS-backed and "
            "tree-sitter helpers instead, in priority order:"
        )
        banner_lines.append(
            "  1) trace_execution_flow(symbol=..., direction=...) — call/ret graph "
            "via the project's MCP vector store + KG; works without Joern overlays."
        )
        banner_lines.append(
            "  2) kg_query(entity=..., relationship='called_by'|'calls'|'imports') "
            "— enumerate callers / callees / imports from the MVS knowledge graph."
        )
        banner_lines.append(
            "  3) find_definition(symbol=...) and read_enclosing_symbol(file, line) "
            "— tree-sitter precise definitions and enclosing function bodies; "
            "always available regardless of Joern status."
        )
        banner_lines.append(
            "  4) trace_condition_guards(file, symbol, line_start, line_end) — "
            "tree-sitter condition / guard extraction for control-dependency reasoning."
        )
        banner_lines.append(
            "  5) search_similar(file_path=..., function_name=...) and "
            "search_hybrid(query=...) — find structurally / semantically similar "
            "code paths (caller patterns, error-handling neighbours)."
        )
        banner_lines.append(
            "* When the dataflow chain cannot be reconstructed end-to-end via these "
            "tools, set trace_status='partial' with concrete missing_links describing "
            "WHICH dataflow edges are unverified (e.g. 'caller-of-X identified but "
            "value flow X → sink not confirmed') rather than padding the chain with "
            "speculative nodes. Partial traces with honest missing_links are far "
            "more useful to the fixer than confident-looking traces built on guesses."
        )
        lines.append("\n" + "\n".join(banner_lines))
    return "\n".join(lines)


def _crash_anchors_to_dicts(anchors: list[CrashAnchor]) -> list[dict[str, Any]]:
    return [anchor.model_dump(mode="json") for anchor in anchors]


def _normalise_path_for_match(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _node_targets_anchor(node: TraceNode, file_path: str, line: int) -> bool:
    if not node.file_path:
        return False
    npath = _normalise_path_for_match(node.file_path)
    apath = _normalise_path_for_match(file_path)
    if npath != apath:
        a_basename = apath.rsplit("/", 1)[-1]
        if not (a_basename and (npath == a_basename or npath.endswith("/" + a_basename))):
            return False
    if not node.line_start:
        return False
    try:
        node_line = int(node.line_start)
    except (TypeError, ValueError):
        return False
    return abs(node_line - int(line)) <= 5


def _has_skeleton_autofilled_evidence(
    skeleton_nodes: list[TraceNode] | None,
    crash_anchors: list[CrashAnchor],
) -> bool:
    """Return True iff the skeleton already preloaded source around an anchor.

    A skeleton ``crash_anchor`` node counts as evidence when:

    * it carries ``metadata['crash_site_source_autofilled'] == True`` (set by
      :meth:`TraceAgent._read_anchor_source_window` when the file read
      succeeded), AND
    * ``code_context`` is non-trivial — a sanity check against the case
      where the metadata flag is set but the body is empty for any reason.

    The function is intentionally permissive about path / line matching: the
    autofilled flag is only ever set after a successful read at the anchor's
    own file:line, so cross-checking again here would be redundant.
    """
    if not skeleton_nodes or not crash_anchors:
        return False
    for node in skeleton_nodes:
        metadata = node.metadata or {}
        if not metadata.get("crash_site_source_autofilled"):
            continue
        if (node.code_context or "").strip():
            return True
    return False


def _has_crash_site_evidence(
    llm_added_nodes: list[TraceNode],
    crash_anchors: list[CrashAnchor],
    *,
    project_root: Path,
    backend: HeuristicTraceBackend,
    skeleton_nodes: list[TraceNode] | None = None,
) -> bool:
    """Return True when at least one trace node carries the literal source
    statement at a crash anchor's file:line.

    "Literal source statement" means: ``code_context`` contains a non-trivial
    line read from the source file, not just the sanitizer summary.

    Two evidence paths are accepted, in order of preference:

    1. The trace LLM added its own ``add_trace_node`` call with real source
       content for the anchor.  This is the original (and ideal) signal.
    2. The deterministic skeleton already loaded source around the anchor
       (see :meth:`TraceAgent._read_anchor_source_window`) and tagged the
       resulting node with ``crash_site_source_autofilled=True``.  Without
       this fallback, smaller trace models that never call ``read_file``
       leave the verification stage stuck on ``crash_site_source_unread``,
       even though the source is trivially loadable.
    """
    if not crash_anchors:
        return True
    if _has_skeleton_autofilled_evidence(skeleton_nodes, crash_anchors):
        return True
    if not llm_added_nodes:
        return False
    for anchor in crash_anchors:
        file_path = (anchor.file_path or "").strip()
        line = anchor.line
        if not file_path or not line:
            continue
        nearby = [node for node in llm_added_nodes if _node_targets_anchor(node, file_path, line)]
        if not nearby:
            continue
        try:
            content = backend.read_file(project_root / file_path)
        except Exception:
            content = ""
        source_lines = content.splitlines() if content else []
        if not source_lines:
            # No source available — accept a node that targets the anchor
            # with non-trivial code_context as the best evidence we have.
            for node in nearby:
                ctx = (node.code_context or "").strip()
                if len(ctx) >= 8 and ctx != (anchor.raw or "").strip():
                    return True
            continue
        idx_lo = max(0, int(line) - 3)
        idx_hi = min(len(source_lines), int(line) + 2)
        snippets = [
            stripped
            for stripped in (s.strip() for s in source_lines[idx_lo:idx_hi])
            if len(stripped) >= 6
        ]
        if not snippets:
            continue
        for node in nearby:
            ctx = (node.code_context or "").strip()
            if not ctx:
                continue
            if any(snippet in ctx for snippet in snippets):
                return True
    return False


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
