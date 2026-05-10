"""Tool definitions for the LLM-driven TraceSubagent.

The LLM uses these tools to explore the code around a candidate,
accumulating TraceNode objects into a mutable list. After the loop,
the caller assembles the final TraceResult from those nodes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
from minisweagent.security.llm_loop import ToolDef, make_finish_schema
from minisweagent.security.models import TraceNode, TraceRequest

_PREVIEW_ITEM_LIMIT = 6
_PREVIEW_TEXT_LIMIT = 320
_PREVIEW_CODE_LIMIT = 800

# Maximum number of source lines `read_candidate_context` returns before it
# clamps the window around the centre of the candidate range.  Wide candidate
# ranges (whole files) otherwise blow the LLM's context budget on a single
# call.  The cap matches roughly one screen of code on either side of the
# anchor and keeps subsequent refinement calls affordable.
_CANDIDATE_CONTEXT_MAX_LINES = 100
_CANDIDATE_CONTEXT_HALF_WINDOW = 30

# Granularity for overlap-aware dedup of read_enclosing_symbol /
# read_symbol_context.  Two requests whose normalised buckets fully cover an
# already-read window are treated as redundant; this stops the LLM from
# burning steps re-reading nearly identical regions.
_READ_DEDUP_BUCKET = 20

# Generic libc / syscall sinks that Joern likes to surface for any C project.
# When we are tracing a `native_cve` candidate these almost always point at
# unrelated subsystems (e.g. logging or fs paths) and only add noise to the
# skeleton, so we strip them unless the sink lives inside the candidate file.
_NATIVE_CVE_SYSCALL_SINKS = frozenset(
    {
        "open",
        "openat",
        "fopen",
        "creat",
        "read",
        "pread",
        "write",
        "pwrite",
        "send",
        "sendto",
        "recv",
        "recvfrom",
        "opendir",
        "readdir",
        "closedir",
        "stat",
        "lstat",
        "fstat",
        "access",
        "rename",
        "unlink",
        "remove",
        "mkdir",
        "rmdir",
        "chmod",
        "chown",
        "exec",
        "execve",
        "execvp",
        "system",
        "popen",
        "puts",
        "fputs",
        "printf",
        "fprintf",
        "snprintf",
        "vsnprintf",
    }
)

TRACE_FINISH_SCHEMA = make_finish_schema(
    description=(
        "Signal that trace exploration is complete. "
        "Provide your assessment of the trace status and confidence."
    ),
    properties={
        "trace_status": {
            "type": "string",
            "enum": ["complete", "partial", "broken"],
            "description": (
                "complete = source + sink + edges found; "
                "partial = only source OR sink found; "
                "broken = neither source nor sink found."
            ),
        },
        "trace_confidence": {
            "type": "number",
            "description": "Confidence score 0.0–1.0 for the reconstructed trace.",
        },
        "summary": {
            "type": "string",
            "description": "1-3 sentence summary of what the trace reveals.",
        },
        "missing_links": {
            "type": "array",
            "items": {"type": "string"},
            "description": "List of gaps in the trace (e.g. 'Missing source-side context.').",
        },
        "followup_queries": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Targeted queries to fill the missing links, if any.",
        },
    },
    required=["trace_status", "trace_confidence", "summary"],
)


def make_trace_tools(
    *,
    backend: HeuristicTraceBackend,
    retrieval_backend: RetrievalBackend | None,
    joern_client: object | None,
    request: TraceRequest,
    project_root: Path,
    gathered_nodes: list[TraceNode],
    tool_profile: str = "full",
    degradation_notices: list[dict[str, Any]] | None = None,
) -> list[ToolDef]:
    """Build tool definitions and handlers for the TraceSubagent loop.

    ``gathered_nodes`` is a mutable list; handlers append discovered
    TraceNode objects so the caller can build TraceEdges and the final
    TraceResult after the loop.
    """

    joern_disabled = joern_client is None or any(_is_terminal_joern_failure(item) for item in (degradation_notices or []))
    seen_read_buckets: dict[tuple[str, str], list[tuple[int, int, int]]] = {}

    candidate_file = (request.candidate.file_path or "").strip()
    vulnerability_family = request.intent.vulnerability_family or ""

    def _joern_unavailable_payload(reason: str) -> str:
        return json.dumps(
            {
                "backend": "joern",
                "found": False,
                "results": [],
                "paths": [],
                "ok": False,
                "status": "unavailable",
                "error": reason,
                "error_kind": "disabled_for_run",
                "fallback_used": True,
            }
        )

    def _joern_dataflow_unavailable_payload() -> str:
        return json.dumps(
            {
                "backend": "joern",
                "found": False,
                "results": [],
                "paths": [],
                "ok": False,
                "status": "unavailable",
                "error": "joern dataflow overlays are unavailable; structural-only Joern mode is active",
                "error_kind": "dataflow_unavailable",
                "fallback_used": True,
                "joern_structural_ok": True,
                "joern_dataflow_ok": False,
                "joern_load_mode": "structural_only",
            }
        )

    def _json_preview(payload: Any) -> str:
        return json.dumps(payload, ensure_ascii=False)

    def _shape_code_payload(payload: dict[str, Any]) -> dict[str, Any]:
        shaped = dict(payload)
        code = str(shaped.get("code", "") or "")
        truncated, preview = _truncate_text(code, limit=_PREVIEW_CODE_LIMIT)
        shaped["code"] = preview
        shaped["preview_lines"] = preview.count("\n") + 1 if preview else 0
        if truncated:
            shaped["truncated"] = True
        return shaped

    def _shape_backend_preview(payload: dict[str, Any]) -> dict[str, Any]:
        shaped: dict[str, Any] = {}
        for key in (
            "backend",
            "operation",
            "ok",
            "status",
            "error",
            "error_kind",
            "fallback_used",
            "detail",
            "message",
            "file",
            "file_path",
            "entry_point",
            "direction",
            "depth",
            "entity",
            "relationship",
            "found",
            "skipped",
            "reason",
            "guidance",
            "entry",
        ):
            if key in payload:
                value = payload[key]
                if isinstance(value, str):
                    _, value = _truncate_text(
                        value,
                        limit=_PREVIEW_CODE_LIMIT if key in {"detail"} else _PREVIEW_TEXT_LIMIT,
                    )
                shaped[key] = value
        for key in ("results", "paths", "nodes", "edges", "hits"):
            if key in payload:
                items = payload.get(key) or []
                if isinstance(items, list):
                    shaped[f"{key}_count"] = len(items)
                    shaped[key] = [_compact_preview_item(item) for item in items[:_PREVIEW_ITEM_LIMIT]]
                    if len(items) > _PREVIEW_ITEM_LIMIT:
                        shaped[f"{key}_truncated"] = True
        for key in ("summary", "content", "snippet", "code"):
            if key in payload:
                limit = _PREVIEW_CODE_LIMIT if key in {"code"} else _PREVIEW_TEXT_LIMIT
                _, shaped[key] = _truncate_text(str(payload[key] or ""), limit=limit)
        return shaped

    async def read_candidate_context(radius: int = 5) -> str:
        """Read the code window around the candidate anchor point.

        Args:
            radius: Number of extra lines to include above and below (default 5).
        """
        original_start = request.candidate.line_start
        original_end = request.candidate.line_end
        effective_start, effective_end, truncated = _clamp_candidate_window(
            original_start,
            original_end,
            request.crash_anchors,
            request.candidate.file_path,
        )
        snippet = backend.read_file_window(
            project_root,
            request.candidate.file_path,
            effective_start,
            effective_end,
            radius=radius,
        )
        payload: dict[str, Any] = {
            "file": request.candidate.file_path,
            "line_start": effective_start,
            "line_end": effective_end,
            "symbol": request.candidate.symbol,
            "code": snippet,
        }
        if truncated:
            payload["truncated_to_center"] = True
            payload["original_line_start"] = original_start
            payload["original_line_end"] = original_end
            payload["guidance"] = (
                "Candidate range was wider than "
                f"{_CANDIDATE_CONTEXT_MAX_LINES} lines; output was clamped to the "
                f"crash-site / range centre. Use read_enclosing_symbol or "
                "read_symbol_context with a narrower line range when you need "
                "more focused context."
            )
        return json.dumps(_shape_code_payload(payload))

    async def read_symbol_context(file_path: str, symbol: str, radius: int = 5) -> str:
        """Read a code window around the first occurrence of a symbol in a file.

        Args:
            file_path: Relative path to the file.
            symbol: Symbol name to locate.
            radius: Lines above and below to include.
        """
        content = backend.read_file(project_root / file_path)
        if not content:
            return _json_preview(
                {
                    "file": file_path,
                    "symbol": symbol,
                    "line": None,
                    "code": "",
                    "found": False,
                    "status": "file_missing",
                }
            )
        line_no, _ = backend._first_line_with(content, symbol)
        if line_no is None:
            return _json_preview(
                {
                    "file": file_path,
                    "symbol": symbol,
                    "line": None,
                    "code": "",
                    "found": False,
                    "status": "symbol_not_found",
                }
            )
        window_start = max(line_no - radius, 1)
        window_end = line_no + radius
        if _is_overlapping_read_request(
            seen_read_buckets, "read_symbol_context", file_path, window_start, window_end
        ):
            return _json_preview(
                {
                    "file": file_path,
                    "symbol": symbol,
                    "line": line_no,
                    "found": True,
                    "status": "duplicate_request",
                    "guidance": (
                        "A nearby window for this file/symbol was already read in this trace run. "
                        "Use a different file or much narrower range, or call _finish."
                    ),
                }
            )
        _record_read_request(
            seen_read_buckets, "read_symbol_context", file_path, window_start, window_end
        )
        snippet = backend.line_window(content, line_no, line_no, radius)
        return _json_preview(
            _shape_code_payload(
                {"file": file_path, "symbol": symbol, "line": line_no, "code": snippet, "found": True, "status": "ready"}
            )
        )

    async def search_symbol_refs(symbol: str, max_results: int = 15) -> str:
        """Find all occurrences of a symbol across the project.

        Args:
            symbol: The variable or function name to search for.
            max_results: Maximum number of results (default 15).
        """
        results = backend.search_symbol_in_project(project_root, symbol, max_results=max_results)
        return json.dumps({"symbol": symbol, "found": len(results), "results": results[:20]})

    async def find_definition(symbol: str, file_hint: str = "") -> str:
        """Find a definition-like code block for a symbol.

        Args:
            symbol: The symbol to resolve.
            file_hint: Optional relative file path to prioritize.
        """
        result = backend.find_definition(project_root, symbol, file_hint=file_hint)
        shaped_result = _shape_code_payload(result) if result is not None else None
        return _json_preview({"symbol": symbol, "found": result is not None, "result": shaped_result})

    async def search_callers(function_name: str, max_results: int = 12) -> str:
        """Find call sites of a function across the project.

        Args:
            function_name: Name of the function to find callers for.
            max_results: Maximum number of results (default 12).
        """
        results = backend.find_callers(project_root, function_name, max_results=max_results)
        return json.dumps({"function": function_name, "callers": results})

    async def search_callees(file_path: str, line_start: int, line_end: int) -> str:
        """Find functions called within a code region.

        Args:
            file_path: Relative path to the file.
            line_start: First line of the region (1-based).
            line_end: Last line of the region (1-based).
        """
        results = backend.find_callees(project_root, file_path, line_start, line_end)
        return json.dumps({"file": file_path, "callees": results})

    async def read_enclosing_symbol(file_path: str, line_start: int, line_end: int) -> str:
        """Read the enclosing definition or symbol block around a location.

        Args:
            file_path: Relative path to the file.
            line_start: First line of the suspicious region.
            line_end: Last line of the suspicious region.
        """
        if _is_overlapping_read_request(
            seen_read_buckets, "read_enclosing_symbol", file_path, line_start, line_end
        ):
            return _json_preview(
                {
                    "file": file_path,
                    "line_start": line_start,
                    "line_end": line_end,
                    "found": True,
                    "status": "duplicate_request",
                    "guidance": (
                        "A nearby enclosing window in this file was already read in this trace run. "
                        "Use a different file, a substantially different line range, or call _finish."
                    ),
                }
            )
        _record_read_request(
            seen_read_buckets, "read_enclosing_symbol", file_path, line_start, line_end
        )
        result = backend.read_enclosing_symbol(
            project_root,
            file_path,
            line_start=line_start,
            line_end=line_end,
        )
        result.setdefault("status", "ready")
        result.setdefault("found", True)
        return _json_preview(_shape_code_payload(result))

    async def trace_condition_guards(
        file_path: str,
        symbol: str,
        line_start: int | None = None,
        line_end: int | None = None,
        max_results: int = 8,
    ) -> str:
        """Find nearby guard conditions that mention a symbol.

        Args:
            file_path: Relative path to the file.
            symbol: Symbol or variable to inspect.
            line_start: Optional starting line to anchor the search.
            line_end: Optional ending line to anchor the search.
            max_results: Maximum number of guard blocks to return.
        """
        results = backend.trace_condition_guards(
            project_root,
            file_path,
            symbol,
            line_start=line_start,
            line_end=line_end,
            max_results=max_results,
        )
        return _json_preview(
            {
                "file": file_path,
                "symbol": symbol,
                "found": len(results),
                "results": [_shape_code_payload(item) for item in results[:_PREVIEW_ITEM_LIMIT]],
                "results_count": len(results),
                "results_truncated": len(results) > _PREVIEW_ITEM_LIMIT,
            }
        )

    async def dataflow_slice(
        file_path: str = "",
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        direction: str = "forward",
        depth: int = 3,
    ) -> str:
        """Query Joern for local dataflow slices around a symbol or location."""
        nonlocal joern_disabled
        if joern_disabled:
            return _joern_unavailable_payload("joern_disabled_for_run")
        if getattr(backend, "joern_client", None) is not None:
            client_dict = getattr(backend.joern_client, "__dict__", {})
            index_status = client_dict.get("_index_status")
            if isinstance(index_status, dict) and index_status.get("joern_dataflow_ok") is False:
                return _joern_dataflow_unavailable_payload()
        result = await backend.dataflow_slice(
            project_root,
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            direction=direction,
            depth=depth,
        )
        _record_backend_degradation(degradation_notices, "dataflow_slice", result)
        if _is_terminal_joern_failure(result):
            joern_disabled = True
            backend.joern_client = None
        return _json_preview(_shape_backend_preview(result))

    async def trace_taint_flow(
        source_symbol: str = "",
        sink_symbol: str = "",
        file_path: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        depth: int = 4,
    ) -> str:
        """Query Joern for taint-style source-to-sink flow candidates."""
        nonlocal joern_disabled
        if joern_disabled:
            return _joern_unavailable_payload("joern_disabled_for_run")
        if getattr(backend, "joern_client", None) is not None:
            client_dict = getattr(backend.joern_client, "__dict__", {})
            index_status = client_dict.get("_index_status")
            if isinstance(index_status, dict) and index_status.get("joern_dataflow_ok") is False:
                return _joern_dataflow_unavailable_payload()
        result = await backend.trace_taint_flow(
            project_root,
            source_symbol=source_symbol,
            sink_symbol=sink_symbol,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            depth=depth,
        )
        _record_backend_degradation(degradation_notices, "trace_taint_flow", result)
        if _is_terminal_joern_failure(result):
            joern_disabled = True
            backend.joern_client = None
        return _json_preview(_shape_backend_preview(result))

    async def find_reachable_sinks(
        symbol: str = "",
        file_path: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> str:
        """Ask Joern for suspicious sink nodes reachable from the current context."""
        nonlocal joern_disabled
        if joern_disabled:
            return _joern_unavailable_payload("joern_disabled_for_run")
        result = await backend.find_reachable_sinks(
            project_root,
            symbol=symbol,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            limit=limit,
        )
        _record_backend_degradation(degradation_notices, "find_reachable_sinks", result)
        if _is_terminal_joern_failure(result):
            joern_disabled = True
            backend.joern_client = None
        result = filter_reachable_sinks(result, candidate_file, vulnerability_family)
        return _json_preview(_shape_backend_preview(result))

    async def find_control_dependencies(
        file_path: str,
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> str:
        """Ask Joern for control structures governing a suspicious symbol or location."""
        nonlocal joern_disabled
        if joern_disabled:
            return _joern_unavailable_payload("joern_disabled_for_run")
        result = await backend.find_control_dependencies(
            project_root,
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            limit=limit,
        )
        _record_backend_degradation(degradation_notices, "find_control_dependencies", result)
        if _is_terminal_joern_failure(result):
            joern_disabled = True
            backend.joern_client = None
        return _json_preview(_shape_backend_preview(result))

    async def find_error_paths(
        file_path: str = "",
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> str:
        """Ask Joern for nearby error-handling or exceptional paths."""
        nonlocal joern_disabled
        if joern_disabled:
            return _joern_unavailable_payload("joern_disabled_for_run")
        result = await backend.find_error_paths(
            project_root,
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            limit=limit,
        )
        _record_backend_degradation(degradation_notices, "find_error_paths", result)
        if _is_terminal_joern_failure(result):
            joern_disabled = True
            backend.joern_client = None
        return _json_preview(_shape_backend_preview(result))

    async def pattern_lookup(pattern_type: str, max_results: int = 12) -> str:
        """Search for source, sink, or sanitizer patterns in the project.

        Args:
            pattern_type: One of: source, sink, sanitizer, validator, all.
            max_results: Maximum number of results (default 12).
        """
        results = backend.pattern_lookup(project_root, pattern_type, max_results=max_results)
        return json.dumps({"pattern_type": pattern_type, "found": len(results), "results": results})

    async def add_trace_node(
        kind: str,
        file_path: str,
        summary: str,
        line_start: int | None = None,
        line_end: int | None = None,
        symbol: str = "",
        code_context: str = "",
    ) -> str:
        """Record a discovered trace node (source, sink, sanitizer, transform, etc.).

        Args:
            kind: Node kind: source | sink | sanitizer | validator | transform | boundary | unknown.
            file_path: Relative path to the file.
            summary: One-line description of this node.
            line_start: Start line (1-based, optional).
            line_end: End line (1-based, optional).
            symbol: Associated symbol name (optional).
            code_context: Short code snippet (optional).
        """
        allowed = {"source", "transform", "boundary", "sink", "sanitizer", "validator", "unknown"}
        if kind not in allowed:
            return f"Invalid kind {kind!r}. Must be one of: {allowed}"
        node_id = f"{request.candidate_id}:llm:{kind}:{file_path}:{line_start}"
        node = TraceNode(
            node_id=node_id,
            kind=kind,
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            summary=summary,
            code_context=code_context,
        )
        gathered_nodes.append(node)
        return json.dumps({"added_node": node_id, "kind": kind, "total_nodes": len(gathered_nodes)})

    async def semantic_search(query: str, limit: int = 6) -> str:
        """Search for semantically related code when other tools are insufficient.

        Args:
            query: Targeted search query.
            limit: Maximum number of results (default 6).
        """
        if retrieval_backend is None:
            return json.dumps({"message": "Retrieval backend not available."})
        hits = await retrieval_backend.run_retrieval_query(query, project_root, limit=limit)
        summary = [
            {"file": h.file_path, "score": h.score, "snippet": h.snippet[:150]}
            for h in hits
        ]
        return json.dumps({"query": query, "found": len(hits), "results": summary})

    async def kg_query(entity: str, relationship: str = "", limit: int = 20) -> str:
        """Find callers, callees, imports, or related entities via the knowledge graph.

        Use relationship='calls' / 'called_by' for inter-procedural exploration.
        Use relationship='imports' / 'imported_by' to list related files.

        Args:
            entity: Function, class, or module name.
            relationship: Optional relationship type filter.
            limit: Maximum number of results (default 20).
        """
        if retrieval_backend is None:
            return json.dumps({"message": "Retrieval backend not available."})
        result = await retrieval_backend.kg_query(
            entity,
            project_root,
            relationship=relationship or None,
            limit=limit,
        )
        return _json_preview(_shape_backend_preview(result))

    async def trace_execution_flow(entry_point: str, depth: int = 3, direction: str = "outgoing") -> str:
        """Trace the call graph from an entry point up to N hops.

        Prefer this over heuristic search_callers for inter-procedural data-flow
        exploration when the KG index is available.

        Args:
            entry_point: Function name or entity ID to start from.
            depth: Maximum call chain depth (1–8, default 3).
            direction: 'outgoing' (what it calls), 'incoming' (what calls it), or 'both'.
        """
        if retrieval_backend is None:
            return json.dumps({"message": "Retrieval backend not available."})
        client = retrieval_backend._get_mvs_client(project_root)
        result = await client.trace_execution_flow(
            entry_point=entry_point,
            depth=depth,
            direction=direction,
        )
        return _json_preview(_shape_backend_preview(result))

    async def search_similar(file_path: str, function_name: str = "", limit: int = 6) -> str:
        """Find code paths similar to a suspicious file or function.

        Useful for discovering sibling vulnerabilities in related modules.

        Args:
            file_path: Relative path to the reference file.
            function_name: Function name inside the file (optional).
            limit: Maximum number of results (default 6).
        """
        if retrieval_backend is None:
            return json.dumps({"message": "Retrieval backend not available."})
        if not (function_name or "").strip():
            return json.dumps(
                {
                    "found": 0,
                    "file_path": file_path,
                    "skipped": True,
                    "reason": "function_name_required",
                    "guidance": "Provide a narrow function_name to avoid whole-file similarity seeds.",
                }
            )
        hits = await retrieval_backend.search_similar(
            file_path,
            project_root,
            function_name=function_name or None,
            limit=limit,
        )
        summary = [
            {"file": h.file_path, "score": h.score, "snippet": h.snippet[:150]}
            for h in hits
        ]
        return json.dumps({"file_path": file_path, "found": len(hits), "results": summary})

    schemas: list[dict] = [
        {
            "type": "function",
            "function": {
                "name": "read_candidate_context",
                "description": "Read the code around the candidate anchor (starting point for trace).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "radius": {"type": "integer", "description": "Extra lines above/below (default 5)."},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_symbol_context",
                "description": "Read a code window around a symbol in a specific file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string", "description": "Relative file path."},
                        "symbol": {"type": "string", "description": "Symbol name to locate."},
                        "radius": {"type": "integer", "description": "Context lines (default 5)."},
                    },
                    "required": ["file_path", "symbol"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_symbol_refs",
                "description": "Find all usages of a symbol across the project.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string"},
                        "max_results": {"type": "integer"},
                    },
                    "required": ["symbol"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "find_definition",
                "description": "Find a definition-like code block for a symbol, preferably in a hinted file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string"},
                        "file_hint": {"type": "string"},
                    },
                    "required": ["symbol"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_callers",
                "description": "Find where a function is called across the project.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "function_name": {"type": "string"},
                        "max_results": {"type": "integer"},
                    },
                    "required": ["function_name"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_callees",
                "description": "Find functions called within a code region.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "line_start": {"type": "integer"},
                        "line_end": {"type": "integer"},
                    },
                    "required": ["file_path", "line_start", "line_end"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_enclosing_symbol",
                "description": "Read the enclosing definition or AST block around a suspicious line range.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "line_start": {"type": "integer"},
                        "line_end": {"type": "integer"},
                    },
                    "required": ["file_path", "line_start", "line_end"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "trace_condition_guards",
                "description": "Find nearby guard conditions that reference a variable or field.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "symbol": {"type": "string"},
                        "line_start": {"type": "integer"},
                        "line_end": {"type": "integer"},
                        "max_results": {"type": "integer"},
                    },
                    "required": ["file_path", "symbol"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "pattern_lookup",
                "description": "Search for source, sink, or sanitizer patterns in the project.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern_type": {
                            "type": "string",
                            "enum": ["source", "sink", "sanitizer", "validator", "all"],
                        },
                        "max_results": {"type": "integer"},
                    },
                    "required": ["pattern_type"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "add_trace_node",
                "description": (
                    "Record a discovered trace node. You MUST call this at least once with "
                    "kind=source and once with kind=sink before _finish for the trace to be "
                    "considered complete; the deterministic skeleton on its own is treated as "
                    "broken until you anchor explicit source/sink nodes here."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "kind": {
                            "type": "string",
                            "enum": [
                                "source", "transform", "boundary",
                                "sink", "sanitizer", "validator", "unknown",
                            ],
                        },
                        "file_path": {"type": "string"},
                        "summary": {"type": "string"},
                        "line_start": {"type": "integer"},
                        "line_end": {"type": "integer"},
                        "symbol": {"type": "string"},
                        "code_context": {"type": "string"},
                    },
                    "required": ["kind", "file_path", "summary"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "semantic_search",
                "description": "Fall-back semantic search when symbol/pattern tools are insufficient.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "limit": {"type": "integer"},
                    },
                    "required": ["query"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "kg_query",
                "description": (
                    "Find callers, callees, imports, or related entities via the knowledge graph. "
                    "Use before heuristic search_callers/search_callees for better coverage."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "entity": {
                            "type": "string",
                            "description": "Function, class, or module name.",
                        },
                        "relationship": {
                            "type": "string",
                            "enum": ["calls", "called_by", "inherits", "inherited_by", "imports", "imported_by", "contains", "contained_by", ""],
                            "description": "Optional relationship type filter.",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Maximum number of results (default 20).",
                        },
                    },
                    "required": ["entity"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "trace_execution_flow",
                "description": (
                    "Trace the call graph from an entry point up to N hops. "
                    "Prefer this over heuristic search_callers for inter-procedural "
                    "data-flow exploration when the KG index is available."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "entry_point": {
                            "type": "string",
                            "description": "Function name or entity ID to start from.",
                        },
                        "depth": {
                            "type": "integer",
                            "description": "Maximum call chain depth (1-8, default 3).",
                        },
                        "direction": {
                            "type": "string",
                            "enum": ["outgoing", "incoming", "both"],
                            "description": "'outgoing' = what it calls, 'incoming' = what calls it, 'both' = full neighborhood.",
                        },
                    },
                    "required": ["entry_point"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_similar",
                "description": (
                    "Find code paths similar to a suspicious file or function. "
                    "Useful for discovering sibling vulnerabilities in related modules."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {
                            "type": "string",
                            "description": "Relative path to the reference file.",
                        },
                        "function_name": {
                            "type": "string",
                            "description": "Function name inside the file (optional).",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Maximum number of results (default 6).",
                        },
                    },
                    "required": ["file_path"],
                },
            },
        },
    ]
    if joern_client is not None:
        schemas.extend(
            [
                {
                    "type": "function",
                    "function": {
                        "name": "dataflow_slice",
                        "description": "Query Joern for local dataflow slices around a symbol or location.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "file_path": {"type": "string"},
                                "symbol": {"type": "string"},
                                "line_start": {"type": "integer"},
                                "line_end": {"type": "integer"},
                                "direction": {"type": "string", "enum": ["forward", "backward", "both"]},
                                "depth": {"type": "integer"},
                            },
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "trace_taint_flow",
                        "description": "Query Joern for source-to-sink taint flow candidates.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "source_symbol": {"type": "string"},
                                "sink_symbol": {"type": "string"},
                                "file_path": {"type": "string"},
                                "line_start": {"type": "integer"},
                                "line_end": {"type": "integer"},
                                "depth": {"type": "integer"},
                            },
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "find_reachable_sinks",
                        "description": "Ask Joern for suspicious sink nodes reachable from the current context.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "symbol": {"type": "string"},
                                "file_path": {"type": "string"},
                                "line_start": {"type": "integer"},
                                "line_end": {"type": "integer"},
                                "limit": {"type": "integer"},
                            },
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "find_control_dependencies",
                        "description": "Ask Joern for control structures governing a suspicious symbol or location.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "file_path": {"type": "string"},
                                "symbol": {"type": "string"},
                                "line_start": {"type": "integer"},
                                "line_end": {"type": "integer"},
                                "limit": {"type": "integer"},
                            },
                            "required": ["file_path"],
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "find_error_paths",
                        "description": "Ask Joern for nearby error-handling or exceptional paths.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "file_path": {"type": "string"},
                                "symbol": {"type": "string"},
                                "line_start": {"type": "integer"},
                                "line_end": {"type": "integer"},
                                "limit": {"type": "integer"},
                            },
                        },
                    },
                },
            ]
        )

    handlers: dict[str, Callable] = {
        "read_candidate_context": read_candidate_context,
        "read_symbol_context": read_symbol_context,
        "search_symbol_refs": search_symbol_refs,
        "find_definition": find_definition,
        "search_callers": search_callers,
        "search_callees": search_callees,
        "read_enclosing_symbol": read_enclosing_symbol,
        "trace_condition_guards": trace_condition_guards,
        "dataflow_slice": dataflow_slice,
        "trace_taint_flow": trace_taint_flow,
        "find_reachable_sinks": find_reachable_sinks,
        "find_control_dependencies": find_control_dependencies,
        "find_error_paths": find_error_paths,
        "pattern_lookup": pattern_lookup,
        "add_trace_node": add_trace_node,
        "semantic_search": semantic_search,
        "kg_query": kg_query,
        "trace_execution_flow": trace_execution_flow,
        "search_similar": search_similar,
    }
    if tool_profile == "refinement":
        allowed_names = {
            "read_candidate_context",
            "read_symbol_context",
            "read_enclosing_symbol",
            "find_definition",
            "trace_condition_guards",
            "dataflow_slice",
            "trace_taint_flow",
            "find_reachable_sinks",
            "find_control_dependencies",
            "find_error_paths",
            "kg_query",
            "trace_execution_flow",
            "add_trace_node",
        }
        schemas = [schema for schema in schemas if schema["function"]["name"] in allowed_names]

    return [(s, handlers[s["function"]["name"]]) for s in schemas]


def _clamp_candidate_window(
    line_start: int | None,
    line_end: int | None,
    crash_anchors: list[Any] | None,
    candidate_file: str,
) -> tuple[int | None, int | None, bool]:
    """Clamp a wide candidate range to a window centred on the crash site.

    Returns ``(effective_start, effective_end, truncated)``. If the original
    range fits within :data:`_CANDIDATE_CONTEXT_MAX_LINES` lines, it is
    returned unchanged. When ``crash_anchors`` contains an anchor for the
    candidate's file, the window is centred on that anchor; otherwise it is
    centred on the midpoint of the original range.
    """
    if line_start is None or line_end is None:
        return line_start, line_end, False
    if line_end < line_start:
        line_start, line_end = line_end, line_start
    span = line_end - line_start + 1
    if span <= _CANDIDATE_CONTEXT_MAX_LINES:
        return line_start, line_end, False

    centre = (line_start + line_end) // 2
    if crash_anchors and candidate_file:
        normalised_target = _normalise_relative_path(candidate_file)
        for anchor in crash_anchors:
            anchor_path = _normalise_relative_path(getattr(anchor, "file_path", "") or "")
            anchor_line = getattr(anchor, "line", None)
            if not anchor_path or anchor_line is None:
                continue
            if anchor_path == normalised_target or anchor_path.endswith("/" + normalised_target):
                centre = int(anchor_line)
                break

    half = _CANDIDATE_CONTEXT_HALF_WINDOW
    new_start = max(line_start, centre - half)
    new_end = min(line_end, centre + half)
    if new_start > new_end:
        new_start = max(line_start, centre)
        new_end = min(line_end, centre)
    return new_start, new_end, True


def _normalise_relative_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _is_overlapping_read_request(
    seen_read_buckets: dict[tuple[str, str], list[tuple[int, int, int]]],
    tool_name: str,
    file_path: str,
    line_start: int | None,
    line_end: int | None,
) -> bool:
    if line_start is None or line_end is None:
        return False
    if line_end < line_start:
        line_start, line_end = line_end, line_start
    bucket_start = line_start // _READ_DEDUP_BUCKET
    bucket_end = line_end // _READ_DEDUP_BUCKET
    history = seen_read_buckets.get((tool_name, file_path), [])
    new_span = bucket_end - bucket_start
    for prev_start_line, prev_end_line, prev_span in history:
        prev_start_bucket = prev_start_line // _READ_DEDUP_BUCKET
        prev_end_bucket = prev_end_line // _READ_DEDUP_BUCKET
        overlap_start = max(prev_start_bucket, bucket_start)
        overlap_end = min(prev_end_bucket, bucket_end)
        if overlap_end < overlap_start:
            continue
        overlap_span = overlap_end - overlap_start
        if overlap_span >= max(0, min(prev_span, new_span)):
            return True
    return False


def _record_read_request(
    seen_read_buckets: dict[tuple[str, str], list[tuple[int, int, int]]],
    tool_name: str,
    file_path: str,
    line_start: int | None,
    line_end: int | None,
) -> None:
    if line_start is None or line_end is None:
        return
    if line_end < line_start:
        line_start, line_end = line_end, line_start
    bucket_start = line_start // _READ_DEDUP_BUCKET
    bucket_end = line_end // _READ_DEDUP_BUCKET
    history = seen_read_buckets.setdefault((tool_name, file_path), [])
    history.append((line_start, line_end, bucket_end - bucket_start))


def filter_reachable_sinks(
    payload: dict[str, Any],
    candidate_file: str,
    vulnerability_family: str,
) -> dict[str, Any]:
    """Drop generic / cross-file sinks from a Joern reachable-sinks payload.

    ``payload`` is mutated in place when a list field is filtered.  We
    preserve the original count metadata so the LLM can see that some sinks
    were filtered, but the visible items only include candidate-relevant
    entries.
    """
    if not isinstance(payload, dict):
        return payload
    raw_results = payload.get("results")
    if not isinstance(raw_results, list) or not raw_results:
        return payload

    filtered = filter_sink_records(
        raw_results,
        candidate_file=candidate_file,
        vulnerability_family=vulnerability_family,
    )
    if len(filtered) == len(raw_results):
        return payload
    payload["results"] = filtered
    payload.setdefault("results_total_unfiltered", len(raw_results))
    payload["results_filtered_out"] = len(raw_results) - len(filtered)
    payload.setdefault(
        "results_filter_reason",
        "Dropped generic / cross-file sinks for relevance to candidate.",
    )
    return payload


def filter_sink_records(
    records: list[dict[str, Any]],
    *,
    candidate_file: str,
    vulnerability_family: str,
) -> list[dict[str, Any]]:
    """Return only the records that are plausibly related to the candidate.

    A sink record is considered relevant when at least one of:
    - it has no ``file`` / ``file_path`` attached (cannot disprove relevance);
    - its file matches ``candidate_file`` (same module);
    - it is not on the generic-syscall denylist for ``native_cve``.
    """
    if not records:
        return records
    normalised_candidate = _normalise_relative_path(candidate_file or "")
    is_native_cve = vulnerability_family == "native_cve"
    kept: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            kept.append(record)
            continue
        sink_file = _normalise_relative_path(
            str(record.get("file") or record.get("file_path") or "")
        )
        sink_name = str(
            record.get("name")
            or record.get("symbol")
            or record.get("label")
            or record.get("id")
            or ""
        ).strip()
        sink_kind = str(record.get("kind") or record.get("type") or "").lower()
        same_file = bool(
            normalised_candidate
            and sink_file
            and (
                sink_file == normalised_candidate
                or sink_file.endswith("/" + normalised_candidate)
                or normalised_candidate.endswith("/" + sink_file)
            )
        )
        # Records without any file information cannot be confidently
        # rejected — keep them so the LLM can decide.
        if not sink_file:
            kept.append(record)
            continue
        if (
            is_native_cve
            and sink_name.lower() in _NATIVE_CVE_SYSCALL_SINKS
            and not same_file
        ):
            continue
        if (
            normalised_candidate
            and not same_file
            and sink_kind in {"call", "method", "function"}
            and is_native_cve
        ):
            continue
        kept.append(record)
    return kept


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


def _record_backend_degradation(
    degradation_notices: list[dict[str, Any]] | None,
    operation: str,
    payload: dict[str, Any],
) -> None:
    if degradation_notices is None:
        return
    status = str(payload.get("status", ""))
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
        for item in degradation_notices
    }
    if key not in existing:
        degradation_notices.append(notice)


def _truncate_text(text: str, *, limit: int) -> tuple[bool, str]:
    if len(text) <= limit:
        return False, text
    marker = "... [truncated]"
    if limit <= len(marker):
        return True, text[:limit]
    return True, text[: limit - len(marker)] + marker


def _compact_preview_item(item: Any) -> Any:
    if isinstance(item, dict):
        preview: dict[str, Any] = {}
        for key, value in item.items():
            if isinstance(value, str):
                limit = _PREVIEW_CODE_LIMIT if key in {"code", "content"} else _PREVIEW_TEXT_LIMIT
                truncated, compacted = _truncate_text(value, limit=limit)
                preview[key] = compacted
                if truncated:
                    preview[f"{key}_truncated"] = True
            elif isinstance(value, list):
                preview[key] = [_compact_preview_item(elem) for elem in value[:_PREVIEW_ITEM_LIMIT]]
                if len(value) > _PREVIEW_ITEM_LIMIT:
                    preview[f"{key}_truncated"] = True
                    preview[f"{key}_count"] = len(value)
            elif isinstance(value, dict):
                preview[key] = _compact_preview_item(value)
            else:
                preview[key] = value
        return preview
    if isinstance(item, list):
        preview_items = [_compact_preview_item(elem) for elem in item[:_PREVIEW_ITEM_LIMIT]]
        if len(item) > _PREVIEW_ITEM_LIMIT:
            preview_items.append({"truncated": True, "total": len(item)})
        return preview_items
    if isinstance(item, str):
        return _truncate_text(item, limit=_PREVIEW_TEXT_LIMIT)[1]
    return item
