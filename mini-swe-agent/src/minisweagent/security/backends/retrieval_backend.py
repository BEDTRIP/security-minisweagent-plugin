"""Deterministic retrieval logic extracted from RetrievalSubagent.

This module provides the tool execution layer that the LLM-driven
RetrievalSubagent uses via tool calls. All decision-making is removed;
only deterministic fact-gathering remains.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from minisweagent.security.adapters import search_with_adapters
from minisweagent.security.models import (
    CandidateLocation,
    SecurityEvidence,
    SecurityFinding,
    TaskIntent,
)
from minisweagent.security.sast import SecuritySASTRunner


class RetrievalBackend:
    """Deterministic retrieval and correlation helpers.

    All methods are stateless fact-gatherers. The LLM-driven RetrievalSubagent
    calls these via tools to collect evidence; it then decides which candidates
    are significant and how to group them.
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
    ) -> None:
        self.retrieval_limit = retrieval_limit
        self.aci_repo_path = aci_repo_path
        self.mvs_repo_path = mvs_repo_path
        self.mvs_mode = mvs_mode
        self.execution_env = execution_env
        self.mvs_container_repo_path = mvs_container_repo_path
        self.mvs_container_runtime_path = mvs_container_runtime_path
        self.mvs_container_python = mvs_container_python
        self.mvs_bootstrap_timeout = mvs_bootstrap_timeout
        self.mvs_search_timeout = mvs_search_timeout
        self.mvs_server_host = mvs_server_host
        self.mvs_server_port = mvs_server_port
        self.mvs_server_connect_timeout = mvs_server_connect_timeout
        self._mvs_client: Any = None  # lazily created MvsClient

    # ------------------------------------------------------------------
    # Tool-facing methods (called directly by agent tool wrappers)
    # ------------------------------------------------------------------

    def select_tools(self, intent: TaskIntent) -> list[str]:
        """Return the SAST tools suggested for a given intent."""
        return list(dict.fromkeys(intent.enabled_sast_tools))

    def run_sast(self, project_root: Path, tools: list[str]) -> list[SecurityFinding]:
        """Run one or more SAST tools and return normalised findings."""
        return SecuritySASTRunner(tools).run(project_root).finding_candidates

    async def run_retrieval_query(
        self,
        query: str,
        project_root: Path,
        *,
        limit: int | None = None,
    ) -> list[SecurityEvidence]:
        """Execute a single semantic retrieval query."""
        return await search_with_adapters(
            query,
            project_root,
            limit=limit or self.retrieval_limit,
            aci_repo_path=self.aci_repo_path,
            mvs_repo_path=self.mvs_repo_path,
            mvs_mode=self.mvs_mode,
            execution_env=self.execution_env,
            mvs_container_repo_path=self.mvs_container_repo_path,
            mvs_container_runtime_path=self.mvs_container_runtime_path,
            mvs_container_python=self.mvs_container_python,
            mvs_bootstrap_timeout=self.mvs_bootstrap_timeout,
            mvs_search_timeout=self.mvs_search_timeout,
            mvs_server_host=self.mvs_server_host,
            mvs_server_port=self.mvs_server_port,
            mvs_server_connect_timeout=self.mvs_server_connect_timeout,
        )

    async def run_retrieval(
        self,
        task: str,
        intent: TaskIntent,
        project_root: Path,
        followup_constraints: list[str],
    ) -> list[SecurityEvidence]:
        """Execute all expanded queries and de-duplicate results."""
        evidence: list[SecurityEvidence] = []
        for query in self.expanded_queries(task, intent, followup_constraints):
            evidence.extend(await self.run_retrieval_query(query, project_root))
        deduped: dict[str, SecurityEvidence] = {}
        for item in evidence:
            existing = deduped.get(item.location_key)
            if existing is None or item.score > existing.score:
                deduped[item.location_key] = item
        hits = list(deduped.values())
        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[: self.retrieval_limit * 2]

    # ------------------------------------------------------------------
    # MVS-backed methods (real vector/KG search)
    # ------------------------------------------------------------------

    def _get_mvs_client(self, project_root: Path) -> Any:
        """Return a cached MvsClient for the given project root."""
        from minisweagent.security.backends.mvs_client import create_mvs_client

        if self._mvs_client is None or self._mvs_client.project_root != project_root:
            mvs_repo = Path(self.mvs_repo_path) if self.mvs_repo_path else None
            self._mvs_client = create_mvs_client(
                project_root,
                mvs_repo_path=mvs_repo,
                mvs_mode=self.mvs_mode,
                execution_env=self.execution_env,
                container_repo_path=self.mvs_container_repo_path,
                container_runtime_path=self.mvs_container_runtime_path,
                container_python=self.mvs_container_python,
                bootstrap_timeout=self.mvs_bootstrap_timeout,
                search_timeout=self.mvs_search_timeout,
                mvs_server_host=self.mvs_server_host,
                mvs_server_port=self.mvs_server_port,
                mvs_server_connect_timeout=self.mvs_server_connect_timeout,
            )
        return self._mvs_client

    def get_mvs_operation_status(self, project_root: Path, op_name: str) -> dict[str, Any] | None:
        client = self._get_mvs_client(project_root)
        getter = getattr(client, "get_last_operation_status", None)
        if getter is None:
            return None
        return getter(op_name)

    async def search_similar(
        self,
        file_path: str,
        project_root: Path,
        *,
        function_name: str | None = None,
        limit: int | None = None,
    ) -> list[SecurityEvidence]:
        """Find code structurally similar to a file/function via MVS."""
        client = self._get_mvs_client(project_root)
        return await client.search_similar(
            file_path=file_path,
            function_name=function_name,
            limit=limit or self.retrieval_limit,
        )

    async def kg_query(
        self,
        entity: str,
        project_root: Path,
        *,
        relationship: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Query the MVS knowledge graph for entities/relationships."""
        client = self._get_mvs_client(project_root)
        return await client.kg_query(entity, relationship=relationship, limit=limit)

    async def search_hybrid(
        self,
        query: str,
        project_root: Path,
        *,
        limit: int | None = None,
        strategies: list[str] | None = None,
    ) -> list[SecurityEvidence]:
        """RRF fusion search (semantic + BM25 + KG) via MVS."""
        client = self._get_mvs_client(project_root)
        return await client.search_hybrid(
            query=query,
            limit=limit or self.retrieval_limit,
            strategies=strategies,
        )

    async def ensure_project_indexed(self, project_root: Path, *, force: bool = False) -> bool:
        """Ensure the project is indexed in MVS. Returns True on success."""
        client = self._get_mvs_client(project_root)
        return await client.ensure_indexed(project_root, force=force)

    # ------------------------------------------------------------------
    # Decision-support helpers (may be called as tools or internally)
    # ------------------------------------------------------------------

    def expanded_queries(
        self,
        task: str,
        intent: TaskIntent,
        followup_constraints: list[str],
    ) -> list[str]:
        """Build the full list of retrieval queries for an intent."""
        queries = [task.strip()] if task.strip() else []
        queries.extend(intent.query_expansions)
        queries.extend(followup_constraints)
        return list(dict.fromkeys(q for q in queries if q))

    def correlate(
        self,
        alerts: list[SecurityFinding],
        rag_hits: list[SecurityEvidence],
        intent: TaskIntent,
    ) -> list[CandidateLocation]:
        """Group alerts and RAG hits by file into candidate locations."""
        alerts_by_path: dict[str, list[SecurityFinding]] = defaultdict(list)
        rag_by_path: dict[str, list[SecurityEvidence]] = defaultdict(list)
        for alert in alerts:
            alerts_by_path[alert.file_path].append(alert)
        for hit in rag_hits:
            rag_by_path[hit.file_path].append(hit)

        candidate_paths = {p for p in alerts_by_path | rag_by_path if p}
        candidates: list[CandidateLocation] = []
        for file_path in candidate_paths:
            file_alerts = alerts_by_path.get(file_path, [])
            file_hits = rag_by_path.get(file_path, [])
            line_candidates = [a.line for a in file_alerts if a.line is not None] + [
                h.line_start for h in file_hits if h.line_start is not None
            ]
            line_start = min(line_candidates) if line_candidates else None
            line_end = max(line_candidates) if line_candidates else None
            symbol = self.best_symbol(file_hits)
            source_signals = self.source_signals(file_alerts, file_hits, intent)
            evidence_refs = [ref for a in file_alerts for ref in a.evidence_refs] + [
                h.location_key for h in file_hits
            ]
            confidence = self.candidate_confidence(file_alerts, file_hits, intent)
            candidates.append(
                CandidateLocation(
                    file_path=file_path,
                    symbol=symbol,
                    line_start=line_start,
                    line_end=line_end,
                    confidence=confidence,
                    source_signals=source_signals,
                    evidence_refs=list(dict.fromkeys(evidence_refs)),
                    metadata={
                        "alert_count": len(file_alerts),
                        "rag_hit_count": len(file_hits),
                        "family": intent.vulnerability_family,
                    },
                )
            )
        candidates.sort(key=lambda c: c.confidence, reverse=True)
        return candidates

    def best_symbol(self, rag_hits: list[SecurityEvidence]) -> str:
        for hit in rag_hits:
            if hit.symbol:
                return hit.symbol
        for hit in rag_hits:
            sym = hit.metadata.get("symbol")
            if sym:
                return str(sym)
        return ""

    def source_signals(
        self,
        alerts: list[SecurityFinding],
        rag_hits: list[SecurityEvidence],
        intent: TaskIntent,
    ) -> list[str]:
        signals: list[str] = []
        if alerts:
            signals.append("sast_alert_match")
        if rag_hits:
            signals.append("rag_hit_match")
        tags = {tag for item in rag_hits for tag in item.tags}
        if any(tag in intent.preferred_tags for tag in tags):
            signals.append("intent_tag_overlap")
        if alerts and rag_hits:
            signals.append("file_overlap")
        return signals or ["heuristic_retrieval"]

    def candidate_confidence(
        self,
        alerts: list[SecurityFinding],
        rag_hits: list[SecurityEvidence],
        intent: TaskIntent,
    ) -> float:
        confidence = 0.0
        if alerts:
            confidence += min(0.5, max((a.confidence for a in alerts), default=0.0))
        if rag_hits:
            confidence += min(0.35, max((h.score for h in rag_hits), default=0.0) * 0.05)
        tags = {tag for h in rag_hits for tag in h.tags}
        if any(tag in intent.preferred_tags for tag in tags):
            confidence += 0.15
        if any(tag in intent.excluded_tags for tag in tags):
            confidence -= 0.1
        return max(0.05, min(1.0, confidence))

    def coverage_gaps(
        self,
        alerts: list[SecurityFinding],
        rag_hits: list[SecurityEvidence],
        top_locations: list[CandidateLocation],
        candidate_summary: dict[str, Any],
    ) -> list[str]:
        gaps: list[str] = []
        if alerts and not rag_hits:
            gaps.append("SAST findings exist without retrieval support.")
        if rag_hits and not alerts:
            gaps.append("Retrieval produced hotspots without SAST confirmation.")
        if not top_locations:
            gaps.append("No suspicious locations correlated for the current intent.")
        if candidate_summary and not top_locations:
            gaps.append("Follow-up candidates were not re-matched in retrieval.")
        return gaps
