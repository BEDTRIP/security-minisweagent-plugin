"""Heuristic trace backend extracted from TraceSubagent.

The LLM-driven TraceSubagent calls individual methods here via tools to
gather trace evidence. The LLM decides which steps to take and how to
interpret the results; this module only executes them deterministically.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from minisweagent.security.backends.tree_sitter_backend import TreeSitterBackend
from minisweagent.security.metadata import detect_security_tags
from minisweagent.security.models import (
    CandidateArtifactRefs,
    CandidateLocation,
    TraceEdge,
    TraceNode,
    TraceRequest,
    TraceResult,
)

_SOURCE_PATTERNS = [
    r"request\.",
    r"request\[",
    r"\brequest\b",
    r"\bquery_params?\b",
    r"\bform\b",
    r"\bbody\b",
    r"\bjson\b",
    r"\binput\(",
    r"\bargv\b",
]
_SANITIZER_PATTERNS = [
    r"\bsanitize",
    r"\bescape",
    r"\bclean",
    r"\bquote",
    r"\bvalidate",
]

_RISK_NOTES: dict[str, str] = {
    "source": "User-controlled or external input enters the path here.",
    "transform": "Data is transformed or forwarded at this stop point.",
    "boundary": "Cross-boundary transfer may widen impact.",
    "sink": "Sensitive sink reachable from candidate path.",
    "sanitizer": "Potential sanitizer detected; verify relevance to this vulnerability family.",
    "validator": "Potential validator detected; verify whether it neutralizes the input.",
}


def _same_relative_file(left: str, right: str) -> bool:
    """Return True when two relative paths plausibly refer to the same file."""
    if not left or not right:
        return False
    a = left.replace("\\", "/").lstrip("./")
    b = right.replace("\\", "/").lstrip("./")
    if not a or not b:
        return False
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


class HeuristicTraceBackend:
    """Heuristic data-flow trace reconstruction.

    Each public method is a discrete tool the LLM-driven TraceSubagent may
    call. The backend does no reasoning — it just reads files and matches
    patterns.
    """

    def __init__(self, *, joern_client: Any = None, execution_env: Any = None) -> None:
        self.tree_sitter = TreeSitterBackend()
        self.joern_client = joern_client
        self.execution_env = execution_env
        self.container_project_root = str(
            getattr(getattr(execution_env, "config", None), "cwd", "")
        )
        self.project_root: Path | None = None

    def set_project_root(self, project_root: Path) -> None:
        self.project_root = project_root

    # ------------------------------------------------------------------
    # Full-trace entry point (used as a fallback from the agent loop)
    # ------------------------------------------------------------------

    def build_trace(self, request: TraceRequest) -> TraceResult:
        """Build a complete heuristic trace without LLM involvement."""
        project_root = Path(request.project_root)
        self.set_project_root(project_root)
        candidate_path = project_root / request.candidate.file_path
        content = self.read_file(candidate_path)
        anchor = self.build_anchor(request, content)
        trace_subjects = self.extract_trace_subjects(anchor, request)
        local_nodes = self.collect_local_nodes(content, request, anchor, trace_subjects)
        expanded_nodes = self.expand_interprocedural(project_root, trace_subjects, request, local_nodes)
        all_nodes = self.merge_nodes([anchor, *local_nodes, *expanded_nodes])
        source_nodes = [n for n in all_nodes if n.kind == "source"]
        sink_nodes = [n for n in all_nodes if n.kind == "sink"]
        protection_nodes = [n for n in all_nodes if n.kind in {"sanitizer", "validator"}]
        edges = self.connect_nodes(all_nodes)
        risk_notes = {n.node_id: self.risk_note(n) for n in all_nodes if self.risk_note(n)}
        missing_links = self.missing_links(source_nodes, sink_nodes, protection_nodes, edges)
        trace_status = self.trace_status(source_nodes, sink_nodes, edges)
        trace_confidence = self.trace_confidence(
            trace_status, source_nodes, sink_nodes, protection_nodes, request
        )
        refined_candidate = self.refined_candidate(request.candidate, all_nodes)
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
            followup_trace_queries=self.followup_queries(missing_links, trace_subjects),
            refined_candidate=refined_candidate,
            artifact_refs=artifact_refs,
            metadata={"trace_subjects": trace_subjects, "candidate_path": request.candidate.file_path},
        )

    # ------------------------------------------------------------------
    # Individual tool-facing methods
    # ------------------------------------------------------------------

    def read_file(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return self._read_file_from_execution_env(path)

    def _read_file_from_execution_env(self, path: Path) -> str:
        if self.execution_env is None or not hasattr(self.execution_env, "execute_internal"):
            return ""
        container_path = self._container_path_for(path)
        if not container_path:
            return ""
        script = f"""python3 - <<'PY'
from pathlib import Path
path = Path({json.dumps(container_path)})
try:
    print(path.read_text(encoding="utf-8", errors="replace"), end="")
except OSError:
    pass
PY"""
        try:
            output = self.execution_env.execute_internal(
                script,
                cwd=self.container_project_root or None,
                timeout=30,
            )
        except Exception:
            return ""
        if output.get("returncode") != 0:
            return ""
        return str(output.get("output") or "")

    def _container_path_for(self, path: Path) -> str:
        if not self.container_project_root:
            return ""
        project_root = self.project_root
        if project_root is not None:
            try:
                rel = path.relative_to(project_root)
                return f"{self.container_project_root.rstrip('/')}/{rel.as_posix()}"
            except ValueError:
                pass
        return path.as_posix()

    def read_file_window(
        self,
        project_root: Path,
        file_path: str,
        line_start: int | None,
        line_end: int | None,
        radius: int = 5,
    ) -> str:
        """Read a window of lines around the given range from a file."""
        if self.tree_sitter.is_available():
            context = self.tree_sitter.get_enclosing_context(
                project_root,
                file_path,
                line_start=line_start,
                line_end=line_end,
                preview_radius=radius,
            )
            if context is not None:
                return context["code"]
        content = self.read_file(project_root / file_path)
        return self.line_window(content, line_start, line_end, radius)

    def search_symbol_in_file(
        self, project_root: Path, file_path: str, symbol: str
    ) -> list[dict]:
        """Find all occurrences of a symbol in a single file."""
        content = self.read_file(project_root / file_path)
        results = []
        for idx, line in enumerate(content.splitlines(), start=1):
            if symbol in line:
                results.append({"line": idx, "text": line.strip()})
        return results

    def search_symbol_in_project(
        self, project_root: Path, symbol: str, *, max_results: int = 20
    ) -> list[dict]:
        """Find all occurrences of a symbol across the project."""
        results = []
        for path in self._iter_project_code_files(project_root):
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(path.relative_to(project_root))
            for idx, line in enumerate(content.splitlines(), start=1):
                if symbol in line:
                    results.append({"file": rel, "line": idx, "text": line.strip()})
                    if len(results) >= max_results:
                        return results
        return results

    def find_definition(self, project_root: Path, symbol: str, *, file_hint: str = "") -> dict | None:
        definition = self.tree_sitter.find_definition(project_root, symbol, file_hint=file_hint)
        if definition is not None:
            return {**definition, "backend": "tree_sitter", "fallback_used": False}
        pattern = re.compile(rf"\b{re.escape(symbol)}\b")
        for path in self._iter_project_code_files(project_root):
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, line in enumerate(content.splitlines(), start=1):
                if pattern.search(line):
                    rel = str(path.relative_to(project_root))
                    return {
                        "file": rel,
                        "line_start": idx,
                        "line_end": idx,
                        "node_type": "text_match",
                        "code": self.line_window(content, idx, idx),
                        "backend": "heuristic",
                        "fallback_used": True,
                    }
        return None

    def find_callers(
        self, project_root: Path, function_name: str, *, max_results: int = 15
    ) -> list[dict]:
        """Find call sites of a function across the project."""
        pattern = re.compile(rf"\b{re.escape(function_name)}\s*\(")
        results: list[dict] = []
        for path in self._iter_project_code_files(project_root):
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(path.relative_to(project_root))
            for idx, line in enumerate(content.splitlines(), start=1):
                if pattern.search(line):
                    results.append({"file": rel, "line": idx, "text": line.strip()})
                    if len(results) >= max_results:
                        return results
        return results

    def find_callees(
        self, project_root: Path, source_file: str, line_start: int, line_end: int
    ) -> list[dict]:
        """Find function calls made within a code region."""
        content = self.read_file(project_root / source_file)
        lines = content.splitlines()
        snippet = "\n".join(lines[max(0, line_start - 1) : line_end])
        calls = re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", snippet)
        stop_words = {"if", "for", "while", "with", "return", "print", "isinstance", "len", "str", "int"}
        return [{"function": c} for c in dict.fromkeys(c for c in calls if c not in stop_words)]

    def read_enclosing_symbol(
        self,
        project_root: Path,
        file_path: str,
        *,
        line_start: int | None,
        line_end: int | None,
    ) -> dict:
        context = self.tree_sitter.get_enclosing_context(
            project_root,
            file_path,
            line_start=line_start,
            line_end=line_end,
            preview_radius=20,
        )
        if context is not None:
            return {"file": file_path, **context, "backend": "tree_sitter", "fallback_used": False}
        return {
            "file": file_path,
            "line_start": line_start,
            "line_end": line_end,
            "node_type": "line_window",
            "code": self.read_file_window(project_root, file_path, line_start, line_end),
            "backend": "heuristic",
            "fallback_used": True,
        }

    def trace_condition_guards(
        self,
        project_root: Path,
        file_path: str,
        symbol: str,
        *,
        line_start: int | None = None,
        line_end: int | None = None,
        max_results: int = 8,
    ) -> list[dict]:
        guards = self.tree_sitter.trace_condition_guards(
            project_root,
            file_path,
            symbol,
            line_start=line_start,
            line_end=line_end,
            max_results=max_results,
        )
        if guards:
            return [{**guard, "backend": "tree_sitter", "fallback_used": False} for guard in guards]
        content = self.read_file(project_root / file_path)
        if not content:
            return []
        anchor = line_start or line_end or 1
        start = max(anchor - 20, 1)
        end = min(anchor + 20, len(content.splitlines()))
        pattern = re.compile(rf"\b(if|while|guard|assert)\b.*\b{re.escape(symbol)}\b", flags=re.IGNORECASE)
        results: list[dict] = []
        for idx, line in enumerate(content.splitlines()[start - 1 : end], start=start):
            if pattern.search(line):
                results.append(
                    {
                        "node_type": "text_guard",
                        "line_start": idx,
                        "line_end": idx,
                        "code": line,
                        "backend": "heuristic",
                        "fallback_used": True,
                    }
                )
                if len(results) >= max_results:
                    break
        return results

    async def dataflow_slice(
        self,
        project_root: Path,
        *,
        file_path: str = "",
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        direction: str = "forward",
        depth: int = 3,
    ) -> dict:
        if self.joern_client is None:
            return self._unavailable_result("joern_not_available")
        return await self.joern_client.dataflow_slice(
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            direction=direction,
            depth=depth,
        )

    async def trace_taint_flow(
        self,
        project_root: Path,
        *,
        source_symbol: str = "",
        sink_symbol: str = "",
        file_path: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        depth: int = 4,
    ) -> dict:
        if self.joern_client is None:
            return self._unavailable_result("joern_not_available")
        return await self.joern_client.trace_taint_flow(
            source_symbol=source_symbol,
            sink_symbol=sink_symbol,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            depth=depth,
        )

    async def find_reachable_sinks(
        self,
        project_root: Path,
        *,
        symbol: str = "",
        file_path: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict:
        if self.joern_client is None:
            return self._unavailable_result("joern_not_available")
        return await self.joern_client.find_reachable_sinks(
            symbol=symbol,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            limit=limit,
        )

    async def find_control_dependencies(
        self,
        project_root: Path,
        *,
        file_path: str,
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict:
        if self.joern_client is None:
            return self._unavailable_result("joern_not_available")
        return await self.joern_client.find_control_dependencies(
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            limit=limit,
        )

    async def find_error_paths(
        self,
        project_root: Path,
        *,
        file_path: str = "",
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict:
        if self.joern_client is None:
            return self._unavailable_result("joern_not_available")
        return await self.joern_client.find_error_paths(
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            limit=limit,
        )

    def pattern_lookup(
        self, project_root: Path, pattern_type: str, *, max_results: int = 15
    ) -> list[dict]:
        """Search for source, sink, or sanitizer patterns in the project."""
        if pattern_type == "source":
            patterns = _SOURCE_PATTERNS
        elif pattern_type in {"sanitizer", "validator"}:
            patterns = _SANITIZER_PATTERNS
        else:
            patterns = _SOURCE_PATTERNS + _SANITIZER_PATTERNS

        results: list[dict] = []
        for path in self._iter_project_code_files(project_root):
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(path.relative_to(project_root))
            for idx, line in enumerate(content.splitlines(), start=1):
                if any(re.search(p, line, flags=re.IGNORECASE) for p in patterns):
                    results.append({"file": rel, "line": idx, "text": line.strip(), "kind": pattern_type})
                    if len(results) >= max_results:
                        return results
        return results

    # ------------------------------------------------------------------
    # Internal helpers (also used by build_trace fallback)
    # ------------------------------------------------------------------

    def build_anchor(self, request: TraceRequest, content: str) -> TraceNode:
        snippet = self.line_window(content, request.candidate.line_start, request.candidate.line_end)
        tags = detect_security_tags(
            snippet or "\n".join(h.snippet for h in request.candidate_rag_hits[:1]),
            request.candidate.file_path,
        )
        kind = "sink" if {"sink", "sql_construction", "command_execution"} & set(tags) else "unknown"
        return TraceNode(
            node_id=f"{request.candidate_id}:anchor",
            kind=kind,
            file_path=request.candidate.file_path,
            symbol=request.candidate.symbol,
            line_start=request.candidate.line_start,
            line_end=request.candidate.line_end,
            summary=snippet.splitlines()[0] if snippet else "Suspicious candidate anchor",
            code_context=snippet,
            metadata={"tags": tags},
        )

    def extract_trace_subjects(self, anchor: TraceNode, request: TraceRequest) -> list[str]:
        subjects: list[str] = []
        if request.candidate.symbol:
            subjects.append(request.candidate.symbol)
        if anchor.code_context:
            subjects.extend(re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]{2,}\b", anchor.code_context))
        for hit in request.candidate_rag_hits[:3]:
            subjects.extend(re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]{2,}\b", hit.snippet))
        stop_words = {"return", "import", "from", "class", "self", "True", "False", "None"}
        filtered = [s for s in subjects if s not in stop_words]
        return list(dict.fromkeys(filtered))[:10]

    def collect_local_nodes(
        self,
        content: str,
        request: TraceRequest,
        anchor: TraceNode,
        trace_subjects: list[str],
    ) -> list[TraceNode]:
        nodes: list[TraceNode] = []
        if not content:
            return nodes
        lines = content.splitlines()
        anchor_line = request.candidate.line_start or 1
        start = max(anchor_line - 25, 1)
        end = min(anchor_line + 25, len(lines))
        for line_no in range(start, end + 1):
            line = lines[line_no - 1]
            lowered = line.lower()
            if any(re.search(p, line, flags=re.IGNORECASE) for p in _SOURCE_PATTERNS):
                nodes.append(
                    TraceNode(
                        node_id=f"{request.candidate_id}:source:{line_no}",
                        kind="source",
                        file_path=request.candidate.file_path,
                        symbol=request.candidate.symbol,
                        line_start=line_no,
                        line_end=line_no,
                        summary=line.strip(),
                        code_context=self.line_window(content, line_no, line_no),
                    )
                )
            elif any(re.search(p, line, flags=re.IGNORECASE) for p in _SANITIZER_PATTERNS):
                kind = "sanitizer" if "escape" in lowered or "sanitize" in lowered else "validator"
                nodes.append(
                    TraceNode(
                        node_id=f"{request.candidate_id}:protection:{line_no}",
                        kind=kind,
                        file_path=request.candidate.file_path,
                        symbol=request.candidate.symbol,
                        line_start=line_no,
                        line_end=line_no,
                        summary=line.strip(),
                        code_context=self.line_window(content, line_no, line_no),
                    )
                )
            elif trace_subjects and any(subj in line for subj in trace_subjects):
                nodes.append(
                    TraceNode(
                        node_id=f"{request.candidate_id}:transform:{line_no}",
                        kind="transform",
                        file_path=request.candidate.file_path,
                        symbol=request.candidate.symbol,
                        line_start=line_no,
                        line_end=line_no,
                        summary=line.strip(),
                        code_context=self.line_window(content, line_no, line_no),
                    )
                )
        return nodes

    def expand_interprocedural(
        self,
        project_root: Path,
        trace_subjects: list[str],
        request: TraceRequest,
        local_nodes: list[TraceNode],
    ) -> list[TraceNode]:
        if not trace_subjects:
            return []
        nodes: list[TraceNode] = []
        candidate_file = request.candidate.file_path
        for path in self._iter_project_code_files(project_root):
            rel = str(path.relative_to(project_root))
            if rel == candidate_file:
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for subject in trace_subjects[:3]:
                line_no, line = self._first_line_with(content, subject)
                if not line_no:
                    continue
                kind = "transform"
                tags = detect_security_tags(line, rel)
                if "source" in tags:
                    kind = "source"
                elif "sink" in tags:
                    kind = "sink"
                nodes.append(
                    TraceNode(
                        node_id=f"{request.candidate_id}:external:{rel}:{line_no}:{subject}",
                        kind=kind,
                        file_path=rel,
                        line_start=line_no,
                        line_end=line_no,
                        summary=line.strip(),
                        code_context=self.line_window(content, line_no, line_no),
                        metadata={"matched_subject": subject},
                    )
                )
                if len(nodes) >= request.max_trace_hops:
                    return nodes
        return nodes

    def infer_node_kind(self, summary: str, file_path: str, *, default: str = "transform") -> str:
        text = summary.lower()
        tags = set(detect_security_tags(summary, file_path))
        if "if " in text or text.startswith("if(") or "assert" in text or "guard" in text:
            if "sanitize" in text or "escape" in text:
                return "sanitizer"
            return "validator"
        if {"sanitizer"} & tags:
            return "sanitizer"
        if {"validator"} & tags:
            return "validator"
        if {"source", "input_boundary"} & tags:
            return "source"
        if {"sink", "sql_construction", "command_execution"} & tags:
            return "sink"
        if {"cross_boundary"} & tags:
            return "boundary"
        return default

    def build_observation_node(
        self,
        candidate_id: str,
        *,
        file_path: str,
        summary: str,
        line_start: int | None = None,
        line_end: int | None = None,
        symbol: str = "",
        code_context: str = "",
        kind: str | None = None,
        node_type: str = "observation",
        metadata: dict[str, Any] | None = None,
    ) -> TraceNode:
        resolved_kind = kind or self.infer_node_kind(summary or code_context, file_path)
        suffix = line_start if line_start is not None else "na"
        return TraceNode(
            node_id=f"{candidate_id}:{node_type}:{file_path}:{suffix}:{resolved_kind}",
            kind=resolved_kind,  # type: ignore[arg-type]
            file_path=file_path,
            symbol=symbol,
            line_start=line_start,
            line_end=line_end,
            summary=summary,
            code_context=code_context,
            metadata=metadata or {},
        )

    def _iter_project_code_files(self, project_root: Path) -> list[Path]:
        files = self.tree_sitter.iter_supported_files(project_root)
        if files:
            return files
        return [
            path
            for path in project_root.rglob("*.py")
            if path.is_file() and not any(part.startswith(".") for part in path.parts)
        ]

    def merge_nodes(self, nodes: list[TraceNode]) -> list[TraceNode]:
        deduped: dict[str, TraceNode] = {}
        for node in nodes:
            key = f"{node.file_path}:{node.line_start}:{node.kind}:{node.summary}"
            deduped.setdefault(key, node)
        return list(deduped.values())

    def connect_nodes(self, nodes: list[TraceNode]) -> list[TraceEdge]:
        edges: list[TraceEdge] = []
        for first, second in zip(nodes, nodes[1:], strict=False):
            relationship = "flows_to"
            if second.kind in {"sanitizer", "validator"}:
                relationship = "checked_by"
            edges.append(
                TraceEdge(
                    source_id=first.node_id,
                    target_id=second.node_id,
                    relationship=relationship,
                    confidence=0.55,
                )
            )
        return edges

    def missing_links(
        self,
        source_nodes: list[TraceNode],
        sink_nodes: list[TraceNode],
        protection_nodes: list[TraceNode],
        edges: list[TraceEdge],
    ) -> list[str]:
        gaps: list[str] = []
        if not source_nodes:
            gaps.append("Missing source-side context.")
        if not sink_nodes:
            gaps.append("Missing sink confirmation.")
        if source_nodes and sink_nodes and not edges:
            gaps.append("Missing transform links between source and sink.")
        if not protection_nodes:
            gaps.append("No sanitizer or validator context found.")
        return gaps

    def trace_status(
        self,
        source_nodes: list[TraceNode],
        sink_nodes: list[TraceNode],
        edges: list[TraceEdge],
    ) -> str:
        if source_nodes and sink_nodes and edges:
            return "complete"
        if source_nodes or sink_nodes:
            return "partial"
        return "broken"

    def trace_confidence(
        self,
        trace_status: str,
        source_nodes: list[TraceNode],
        sink_nodes: list[TraceNode],
        protection_nodes: list[TraceNode],
        request: TraceRequest,
    ) -> float:
        confidence = 0.15
        if trace_status == "complete":
            confidence += 0.5
        elif trace_status == "partial":
            confidence += 0.25
        confidence += min(0.15, 0.05 * len(source_nodes))
        confidence += min(0.15, 0.05 * len(sink_nodes))
        if protection_nodes:
            confidence -= 0.05
        if request.previous_trace and request.previous_trace.trace_status == "complete":
            confidence = max(confidence, request.previous_trace.trace_confidence)
        confidence = self._cap_for_evidence_quality(
            confidence,
            source_nodes=source_nodes,
            sink_nodes=sink_nodes,
            request=request,
        )
        return max(0.05, min(1.0, confidence))

    def _cap_for_evidence_quality(
        self,
        confidence: float,
        *,
        source_nodes: list[TraceNode],
        sink_nodes: list[TraceNode],
        request: TraceRequest,
    ) -> float:
        """Cap the confidence when the trace lacks anchored source/sink evidence.

        The previous heuristic was too generous: a skeleton with only
        Joern-derived sinks in unrelated files could still report
        ``trace_confidence ≈ 0.55``. The cap below makes the score reflect the
        actual evidence quality so the verification stage can short-circuit
        skeleton-only traces.
        """
        candidate_file = (request.candidate.file_path or "").replace("\\", "/").lstrip("./")

        if not source_nodes:
            confidence = min(confidence, 0.30)

        if sink_nodes and candidate_file:
            same_file_sinks = [
                node
                for node in sink_nodes
                if _same_relative_file(node.file_path, candidate_file)
            ]
            if not same_file_sinks:
                confidence = min(confidence, 0.30)

        return confidence

    def refined_candidate(
        self, candidate: CandidateLocation, nodes: list[TraceNode]
    ) -> CandidateLocation | None:
        anchored = [n for n in nodes if n.file_path == candidate.file_path and n.line_start is not None]
        if not anchored:
            return None
        start = min(n.line_start for n in anchored if n.line_start is not None)
        end = max(n.line_end or n.line_start or start for n in anchored)
        if candidate.line_start == start and candidate.line_end == end:
            return None
        return candidate.model_copy(update={"line_start": start, "line_end": end})

    def followup_queries(self, missing_links: list[str], trace_subjects: list[str]) -> list[str]:
        queries: list[str] = []
        if any("source-side" in gap for gap in missing_links):
            queries.extend([f"where does {s} originate" for s in trace_subjects[:2]])
        if any("sink" in gap for gap in missing_links):
            queries.extend([f"where does {s} execute" for s in trace_subjects[:2]])
        if any("transform" in gap for gap in missing_links):
            queries.extend([f"where is {s} passed next" for s in trace_subjects[:2]])
        return list(dict.fromkeys(queries))

    def risk_note(self, node: TraceNode) -> str:
        return _RISK_NOTES.get(node.kind, "")

    def line_window(
        self,
        content: str,
        start_line: int | None,
        end_line: int | None,
        radius: int = 2,
    ) -> str:
        if not content:
            return ""
        lines = content.splitlines()
        anchor_start = max((start_line or 1) - radius, 1)
        anchor_end = min((end_line or start_line or 1) + radius, len(lines))
        return "\n".join(lines[anchor_start - 1 : anchor_end])

    def _first_line_with(self, content: str, subject: str) -> tuple[int | None, str]:
        for idx, line in enumerate(content.splitlines(), start=1):
            if subject in line:
                return idx, line
        return None, ""

    def _unavailable_result(self, error: str) -> dict:
        return {
            "backend": "joern",
            "found": False,
            "results": [],
            "paths": [],
            "fallback_used": True,
            "error": error,
        }
