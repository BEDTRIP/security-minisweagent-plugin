"""Tool definitions for the LLM-driven RetrievalSubagent.

The LLM uses these tools to run SAST scanners and semantic retrieval,
accumulating alerts and RAG hits into mutable lists. The caller assembles
the final RetrievalResult from those lists after the loop finishes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.llm_loop import ToolDef, make_finish_schema
from minisweagent.security.models import SecurityEvidence, SecurityFinding, TaskIntent

RETRIEVAL_FINISH_SCHEMA = make_finish_schema(
    description=(
        "Signal that retrieval is complete. "
        "Provide a brief coverage assessment and the file paths you consider most suspicious."
    ),
    properties={
        "coverage_assessment": {
            "type": "string",
            "description": "1-3 sentence summary of retrieval coverage and any gaps.",
        },
        "top_suspicious_files": {
            "type": "array",
            "items": {"type": "string"},
            "description": "File paths (relative to project root) ranked by suspicion, highest first.",
        },
    },
    required=["coverage_assessment", "top_suspicious_files"],
)


def make_retrieval_tools(
    *,
    backend: RetrievalBackend,
    project_root: Path,
    task: str,
    intent: TaskIntent,
    followup_constraints: list[str],
    previous_alerts: list[SecurityFinding],
    gathered_alerts: list[SecurityFinding],
    gathered_hits: list[SecurityEvidence],
    degradation_notices: list[dict[str, Any]] | None = None,
) -> list[ToolDef]:
    """Build tool definitions and handlers for the RetrievalSubagent loop.

    ``gathered_alerts`` and ``gathered_hits`` are mutable lists; tool
    handlers append results to them so the caller can inspect them after
    the loop completes.
    """

    async def get_suggested_tools() -> str:
        """Return the SAST tools recommended for the current vulnerability family."""
        tools = backend.select_tools(intent)
        return json.dumps({"suggested_tools": tools, "family": intent.vulnerability_family})

    async def get_query_expansions() -> str:
        """Return the query expansions for the current intent."""
        queries = backend.expanded_queries(task, intent, followup_constraints)
        return json.dumps({"queries": queries})

    async def get_previous_alerts() -> str:
        """Return alerts carried over from the previous investigation pass."""
        if not previous_alerts:
            return json.dumps({"message": "No previous alerts."})
        top = previous_alerts[:10]
        return json.dumps(
            [{"tool": a.tool, "title": a.title, "file": a.file_path, "line": a.line} for a in top]
        )

    async def run_sast(tool_name: str, family_hint: str = "") -> str:
        """Run a single SAST tool and return its findings.

        Args:
            tool_name: One of: bandit, semgrep, pip-audit, safety.
            family_hint: Optional vulnerability family hint (informational).
        """
        allowed_tools = backend.select_tools(intent)
        if tool_name not in allowed_tools:
            return json.dumps(
                {
                    "found": 0,
                    "tool": tool_name,
                    "skipped": True,
                    "reason": "tool_not_enabled_for_intent",
                    "allowed_tools": allowed_tools,
                    "family": intent.vulnerability_family,
                }
            )
        findings = backend.run_sast(project_root, [tool_name])
        gathered_alerts.extend(findings)
        summary = [
            {"tool": f.tool, "title": f.title, "file": f.file_path, "line": f.line, "severity": f.severity}
            for f in findings[:20]
        ]
        return json.dumps({"found": len(findings), "tool": tool_name, "top_findings": summary})

    async def semantic_search(query: str, limit: int = 8) -> str:
        """Search the project for code semantically related to the query.

        Args:
            query: The search query.
            limit: Maximum number of results to return (1-16).
        """
        limit = max(1, min(16, limit))
        hits = await backend.run_retrieval_query(query, project_root, limit=limit)
        backend_status = backend.get_mvs_operation_status(project_root, "search_code")
        _record_backend_degradation(degradation_notices, backend_status)
        gathered_hits.extend(hits)
        summary = [
            {"file": h.file_path, "score": h.score, "tags": h.tags, "summary": h.summary[:120]}
            for h in hits
        ]
        payload: dict[str, Any] = {"found": len(hits), "query": query, "results": summary}
        if backend_status and not backend_status.get("ok", False):
            payload["backend_status"] = backend_status
            payload["degraded_backend"] = True
        return json.dumps(payload)

    async def search_hybrid(query: str, limit: int = 8) -> str:
        """Run RRF fusion search (semantic + BM25 + KG) for higher-quality retrieval.

        Prefer this over semantic_search when you need the best possible recall.

        Args:
            query: The search query.
            limit: Maximum number of results to return (1-16).
        """
        limit = max(1, min(16, limit))
        hits = await backend.search_hybrid(query, project_root, limit=limit)
        backend_status = backend.get_mvs_operation_status(project_root, "search_code")
        _record_backend_degradation(degradation_notices, backend_status)
        if not hits:
            # Fall back to standard retrieval when MVS is not available.
            hits = await backend.run_retrieval_query(query, project_root, limit=limit)
        gathered_hits.extend(hits)
        summary = [
            {"file": h.file_path, "score": h.score, "tags": h.tags, "summary": h.summary[:120]}
            for h in hits
        ]
        payload = {"found": len(hits), "query": query, "results": summary}
        if backend_status and not backend_status.get("ok", False):
            payload["backend_status"] = backend_status
            payload["degraded_backend"] = True
        return json.dumps(payload)

    async def search_similar(file_path: str, function_name: str = "", limit: int = 8) -> str:
        """Find code structurally similar to a suspicious file or function.

        Useful for spotting copy-paste vulnerabilities or sibling classes with
        the same flaw.

        Args:
            file_path: Relative path to the reference file.
            function_name: Function name inside the file (optional).
            limit: Maximum number of results (1-16).
        """
        limit = max(1, min(16, limit))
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
        hits = await backend.search_similar(
            file_path,
            project_root,
            function_name=function_name or None,
            limit=limit,
        )
        backend_status = backend.get_mvs_operation_status(project_root, "search_similar")
        _record_backend_degradation(degradation_notices, backend_status)
        gathered_hits.extend(hits)
        summary = [
            {"file": h.file_path, "score": h.score, "tags": h.tags, "summary": h.summary[:120]}
            for h in hits
        ]
        payload: dict[str, Any] = {
            "found": len(hits),
            "file_path": file_path,
            "results": summary,
        }
        if backend_status and not backend_status.get("ok", False):
            payload["backend_status"] = backend_status
            payload["degraded_backend"] = True
        return json.dumps(payload)

    async def kg_query(entity: str, relationship: str = "", limit: int = 20) -> str:
        """Query the knowledge graph for entities related to a function/module.

        Fills the gap for list_related_files (relationship='imports') and
        pattern_search. Use relationship='calls' / 'called_by' / 'inherits' /
        'imported_by' / 'contains'.

        Args:
            entity: Function, class, or module name to query.
            relationship: Optional relationship type filter.
            limit: Maximum number of results.
        """
        result = await backend.kg_query(
            entity,
            project_root,
            relationship=relationship or None,
            limit=limit,
        )
        return json.dumps(result)

    schemas: list[dict] = [
        {
            "type": "function",
            "function": {
                "name": "get_suggested_tools",
                "description": "Get the SAST tools recommended for the current vulnerability family.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_query_expansions",
                "description": "Get intent-based query expansions to guide semantic search.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_previous_alerts",
                "description": "Get alerts from the previous investigation pass (if any).",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_sast",
                "description": "Run a SAST scanner tool to find security issues in the project.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "tool_name": {
                            "type": "string",
                            "enum": ["bandit", "semgrep", "pip-audit", "safety"],
                            "description": "Name of the SAST tool to run.",
                        },
                        "family_hint": {
                            "type": "string",
                            "description": "Optional vulnerability family hint (e.g. 'xss', 'sqli').",
                        },
                    },
                    "required": ["tool_name"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "semantic_search",
                "description": "Search the project codebase for code semantically related to a query.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "The search query.",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Maximum number of results (1-16, default 8).",
                        },
                    },
                    "required": ["query"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_hybrid",
                "description": (
                    "Run RRF fusion search (semantic + BM25 + KG) for higher-quality retrieval. "
                    "Prefer over semantic_search when you need the best possible recall."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "The search query.",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Maximum number of results (1-16, default 8).",
                        },
                    },
                    "required": ["query"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_similar",
                "description": (
                    "Find code structurally similar to a suspicious file or function. "
                    "Useful for spotting copy-paste vulnerabilities or sibling classes with the same flaw."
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
                            "description": "Maximum number of results (1-16, default 8).",
                        },
                    },
                    "required": ["file_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "kg_query",
                "description": (
                    "Query the knowledge graph for entities related to a function/module. "
                    "Use relationship='imports' to list related files, 'calls'/'called_by' for "
                    "callers/callees, 'inherits'/'inherited_by' for class hierarchy."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "entity": {
                            "type": "string",
                            "description": "Function, class, or module name to query.",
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
    ]

    handlers: dict[str, Callable] = {
        "get_suggested_tools": get_suggested_tools,
        "get_query_expansions": get_query_expansions,
        "get_previous_alerts": get_previous_alerts,
        "run_sast": run_sast,
        "semantic_search": semantic_search,
        "search_hybrid": search_hybrid,
        "search_similar": search_similar,
        "kg_query": kg_query,
    }

    return [(s, handlers[s["function"]["name"]]) for s in schemas]


def _record_backend_degradation(
    degradation_notices: list[dict[str, Any]] | None,
    status: dict[str, Any] | None,
) -> None:
    if degradation_notices is None or not status or status.get("ok", False):
        return
    key = (
        str(status.get("backend", "")),
        str(status.get("operation", "")),
        str(status.get("status", "")),
        str(status.get("error", "")),
    )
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
        degradation_notices.append(dict(status))
