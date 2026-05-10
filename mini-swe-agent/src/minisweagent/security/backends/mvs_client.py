"""Thin wrapper over mcp_vector_search.core for the security agent toolset.

Provides lazy initialization of MVS components (SemanticSearchEngine,
KnowledgeGraph) and converts MVS SearchResult objects to SecurityEvidence.
All methods degrade gracefully when mcp_vector_search is not installed or the
project index does not yet exist.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger("security.mvs_client")


def mvs_host_project_root_available(project_root: Path) -> bool:
    """True if ``project_root`` exists as a directory on this machine.

    When the agent uses :class:`DockerEnvironment`, ``cwd`` is a container path
    (e.g. ``/src/njs``). On Windows that resolves to something like
    ``C:\\src\\njs``, which is not the repo on the host — MVS indexing must be
    skipped to avoid noisy failures. Bind-mounted repos still pass this check.
    """
    try:
        return project_root.is_dir()
    except OSError:
        return False


def _ensure_mvs_import_path(repo_path: Path) -> bool:
    """Insert mcp-vector-search/src into sys.path if not already present."""
    src_path = repo_path / "src"
    if not src_path.exists():
        return False
    src_text = str(src_path)
    if src_text not in sys.path:
        sys.path.insert(0, src_text)
    return True


def _default_mvs_repo_path() -> Path:
    """Infer the sibling mcp-vector-search repository path."""
    return Path(__file__).resolve().parents[6] / "mcp-vector-search"


def create_mvs_client(
    project_root: Path,
    *,
    mvs_repo_path: Path | None = None,
    mvs_mode: str = "",
    execution_env: Any = None,
    container_repo_path: str = "/opt/mcp-vector-search",
    container_runtime_path: str = "/opt/mvs-python",
    container_python: str = "python3",
    bootstrap_timeout: int = 900,
    search_timeout: int = 180,
    mvs_server_host: str = "",
    mvs_server_port: int = 0,
    mvs_server_connect_timeout: float = 30.0,
) -> Any:
    """Create the appropriate MVS client for host / container / RPC execution.

    The ``mvs_mode`` switch chooses the backend:

    * ``"rpc_server"`` — talk to the long-lived ``mvs-srv`` sidecar over TCP
      (NDJSON).  Requires ``mvs_server_host`` and ``mvs_server_port``.
    * ``"docker_exec"`` — run Python scripts via ``docker exec`` (legacy path
      kept for backwards compatibility).
    * Anything else — host-side ``MvsClient``.
    """
    if mvs_mode == "rpc_server" and mvs_server_host and mvs_server_port:
        from minisweagent.security.backends.mvs_rpc_client import MvsRpcClient

        return MvsRpcClient(
            project_root,
            host=mvs_server_host,
            port=int(mvs_server_port),
            connect_timeout=float(mvs_server_connect_timeout),
            request_timeout=float(search_timeout),
            bootstrap_timeout=float(bootstrap_timeout),
            mvs_repo_path=mvs_repo_path,
        )
    if mvs_mode == "docker_exec" and execution_env is not None:
        from minisweagent.security.backends.container_mvs_client import DockerExecMvsClient

        return DockerExecMvsClient(
            project_root,
            execution_env=execution_env,
            mvs_repo_path=mvs_repo_path,
            container_repo_path=container_repo_path,
            container_runtime_path=container_runtime_path,
            python_bin=container_python,
            bootstrap_timeout=bootstrap_timeout,
            search_timeout=search_timeout,
        )
    return MvsClient(project_root, mvs_repo_path=mvs_repo_path)


class MvsClient:
    """Thin wrapper over mcp_vector_search.core for the security agent toolset.

    Components are lazily initialized on first use and cached for the lifetime
    of this client.  All public methods return empty results (or safe defaults)
    when MVS is unavailable rather than raising exceptions.
    """

    def __init__(
        self,
        project_root: Path,
        *,
        mvs_repo_path: Path | None = None,
    ) -> None:
        self.project_root = project_root
        self._mvs_repo_path: Path = mvs_repo_path or _default_mvs_repo_path()
        self._engine: Any = None
        self._engine_init_attempted: bool = False
        self._kg: Any = None
        self._kg_init_attempted: bool = False
        self._last_operation_status: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Class-level availability check
    # ------------------------------------------------------------------

    @classmethod
    def is_available(cls, mvs_repo_path: Path | None = None) -> bool:
        """Return True when mcp_vector_search can be imported."""
        repo = mvs_repo_path or _default_mvs_repo_path()
        _ensure_mvs_import_path(repo)
        try:
            import mcp_vector_search  # noqa: F401
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Lazy engine init
    # ------------------------------------------------------------------

    async def _get_engine(self) -> Any:
        """Return (or lazily create) a SemanticSearchEngine for this project."""
        if self._engine is not None:
            return self._engine
        if self._engine_init_attempted:
            return None
        self._engine_init_attempted = True

        if not mvs_host_project_root_available(self.project_root):
            logger.debug(
                "MVS engine skipped: project root is not a host directory (e.g. Docker cwd): %s",
                self.project_root,
            )
            return None

        _ensure_mvs_import_path(self._mvs_repo_path)
        try:
            from mcp_vector_search.core.factory import ComponentFactory

            bundle = await ComponentFactory.create_standard_components(
                project_root=self.project_root,
                include_search_engine=True,
                include_auto_indexer=False,
                enable_auto_reindex=False,
            )
            self._engine = bundle.search_engine
            return self._engine
        except Exception as exc:
            logger.warning("MVS engine init failed: %s", exc)
            return None

    async def _get_kg(self) -> Any:
        """Return (or lazily create) a KnowledgeGraph for this project."""
        if self._kg is not None:
            return self._kg
        if self._kg_init_attempted:
            return None
        self._kg_init_attempted = True

        if not mvs_host_project_root_available(self.project_root):
            logger.debug(
                "MVS KG skipped: project root is not a host directory: %s",
                self.project_root,
            )
            return None

        _ensure_mvs_import_path(self._mvs_repo_path)
        try:
            from mcp_vector_search.core.knowledge_graph import KnowledgeGraph

            kg_path = self.project_root / ".mcp-vector-search" / "knowledge_graph"
            kg = KnowledgeGraph(kg_path)
            await kg.initialize()
            self._kg = kg
            return self._kg
        except Exception as exc:
            logger.warning("MVS KG init failed: %s", exc)
            return None

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    async def search_code(
        self,
        query: str,
        limit: int = 8,
        search_mode: str = "hybrid",
        file_extensions: list[str] | None = None,
        language: str | None = None,
    ) -> list[Any]:
        """Semantic / BM25 / hybrid search over indexed code.

        Returns a list of SecurityEvidence objects, or [] on failure.
        """

        engine = await self._get_engine()
        if engine is None:
            self._record_operation_status(
                "search_code",
                ok=False,
                status="unavailable",
                error="engine_not_available",
                error_kind="engine_unavailable",
                context={"query": query[:120], "search_mode": search_mode, "limit": limit},
            )
            return []
        try:
            from mcp_vector_search.core.search import SearchMode

            _mode_map = {"vector": SearchMode.VECTOR, "bm25": SearchMode.BM25, "hybrid": SearchMode.HYBRID}
            mode = _mode_map.get(search_mode, SearchMode.HYBRID)
            filters: dict[str, str] = {}
            if language:
                filters["language"] = language
            results = await engine.search(
                query=query,
                limit=limit,
                filters=filters or None,
                search_mode=mode,
            )
            evidence = [self._result_to_evidence(r) for r in results]
            self._record_operation_status(
                "search_code",
                ok=True,
                status="ready",
                context={"query": query[:120], "search_mode": search_mode, "limit": limit},
                result_count=len(evidence),
            )
            return evidence
        except Exception as exc:
            logger.warning("MVS search_code failed: %s", exc)
            self._record_operation_status(
                "search_code",
                ok=False,
                status="error",
                error=str(exc),
                error_kind="command_failed",
                context={"query": query[:120], "search_mode": search_mode, "limit": limit},
            )
            return []

    async def search_similar(
        self,
        file_path: str,
        function_name: str | None = None,
        limit: int = 8,
    ) -> list[Any]:
        """Find code structurally similar to a file/function.

        ``file_path`` should be relative to the project root.
        Returns SecurityEvidence objects.
        """
        if not (function_name or "").strip():
            logger.info(
                "Skipping MVS search_similar without function_name to avoid whole-file similarity queries: %s",
                file_path,
            )
            self._record_operation_status(
                "search_similar",
                ok=False,
                status="skipped",
                error="function_name_required",
                error_kind="invalid_request",
                context={"file_path": file_path, "limit": limit},
            )
            return []
        engine = await self._get_engine()
        if engine is None:
            self._record_operation_status(
                "search_similar",
                ok=False,
                status="unavailable",
                error="engine_not_available",
                error_kind="engine_unavailable",
                context={"file_path": file_path, "function_name": function_name, "limit": limit},
            )
            return []
        try:
            abs_path = self.project_root / file_path
            results = await engine.search_similar(
                file_path=abs_path,
                function_name=function_name,
                limit=limit,
            )
            evidence = [self._result_to_evidence(r) for r in results]
            self._record_operation_status(
                "search_similar",
                ok=True,
                status="ready",
                context={"file_path": file_path, "function_name": function_name, "limit": limit},
                result_count=len(evidence),
            )
            return evidence
        except Exception as exc:
            logger.warning("MVS search_similar failed: %s", exc)
            self._record_operation_status(
                "search_similar",
                ok=False,
                status="error",
                error=str(exc),
                error_kind="command_failed",
                context={"file_path": file_path, "function_name": function_name, "limit": limit},
            )
            return []

    async def search_hybrid(
        self,
        query: str,
        limit: int = 8,
        strategies: list[str] | None = None,
    ) -> list[Any]:
        """RRF fusion of semantic + BM25 + KG search.

        Delegates to SemanticSearchEngine with HYBRID mode.
        Returns SecurityEvidence objects.
        """
        return await self.search_code(query, limit=limit, search_mode="hybrid")

    # ------------------------------------------------------------------
    # Knowledge graph
    # ------------------------------------------------------------------

    async def kg_query(
        self,
        entity: str,
        relationship: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Query the knowledge graph for entities/relationships.

        Returns a dict with keys ``entity``, ``relationship``, ``results``,
        and optionally ``error``.
        """
        kg = await self._get_kg()
        if kg is None:
            return {"entity": entity, "relationship": relationship, "results": [], "error": "KG not available"}
        try:
            results: list[dict] = []
            if relationship in ("calls", "called_by"):
                calls = await kg.get_call_graph(entity)
                target_dir = "calls" if relationship == "calls" else "called_by"
                results = [c for c in calls if c.get("direction") == target_dir]
            elif relationship in ("inherits", "inherited_by"):
                hierarchy = await kg.get_inheritance_tree(entity)
                rel_map = {"inherits": "parent", "inherited_by": "child"}
                results = [h for h in hierarchy if h.get("relation") == rel_map[relationship]]
            elif relationship in ("imports", "imported_by", "contains", "contained_by"):
                results = await kg.find_related(entity, max_hops=1)
            else:
                results = await kg.find_related(entity, max_hops=2)
            return {
                "entity": entity,
                "relationship": relationship,
                "results": results[:limit],
            }
        except Exception as exc:
            logger.warning("MVS kg_query failed: %s", exc)
            return {"entity": entity, "relationship": relationship, "results": [], "error": str(exc)}

    async def trace_execution_flow(
        self,
        entry_point: str,
        depth: int = 3,
        direction: str = "outgoing",
    ) -> dict[str, Any]:
        """Trace call graph from an entry point (up to ``depth`` hops).

        Returns dict with keys ``entry``, ``nodes``, ``edges``, ``paths``, etc.
        """
        kg = await self._get_kg()
        if kg is None:
            self._record_operation_status(
                "trace_execution_flow",
                ok=False,
                status="unavailable",
                error="kg_not_available",
                error_kind="kg_unavailable",
                context={"entry_point": entry_point, "depth": depth, "direction": direction},
            )
            return {
                "entry": None,
                "nodes": [],
                "edges": [],
                "paths": [],
                "total_nodes": 0,
                "depth_reached": 0,
                "truncated": False,
                "error": "KG not available",
            }
        try:
            result = await kg.trace_execution_flow(
                entry_point=entry_point,
                depth=depth,
                direction=direction,
            )
            self._record_operation_status(
                "trace_execution_flow",
                ok=True,
                status="ready",
                context={"entry_point": entry_point, "depth": depth, "direction": direction},
                result_count=len(result.get("nodes", []) or []),
            )
            return result
        except Exception as exc:
            logger.warning("MVS trace_execution_flow failed: %s", exc)
            self._record_operation_status(
                "trace_execution_flow",
                ok=False,
                status="error",
                error=str(exc),
                error_kind="command_failed",
                context={"entry_point": entry_point, "depth": depth, "direction": direction},
            )
            return {
                "entry": None,
                "nodes": [],
                "edges": [],
                "paths": [],
                "total_nodes": 0,
                "depth_reached": 0,
                "truncated": False,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # Indexing
    # ------------------------------------------------------------------

    async def ensure_indexed(
        self,
        project_root: Path | None = None,
        *,
        force: bool = False,
    ) -> bool:
        """Ensure the project is indexed in MVS.

        Returns True when indexing succeeds or the index is already current.
        """
        root = project_root or self.project_root
        if not mvs_host_project_root_available(root):
            logger.debug("MVS ensure_indexed skipped (not a host directory): %s", root)
            return False
        _ensure_mvs_import_path(self._mvs_repo_path)
        try:
            from mcp_vector_search.core.factory import ComponentFactory

            bundle = await ComponentFactory.create_standard_components(
                project_root=root,
                include_search_engine=False,
                include_auto_indexer=False,
            )
            result = await bundle.indexer.index_project(force_reindex=force, show_progress=False)
            logger.info(
                "MVS indexing complete: %d files, %d chunks",
                result.files_processed,
                result.chunks_indexed,
            )
            return result.status in ("success", "partial")
        except Exception as exc:
            logger.warning("MVS ensure_indexed failed: %s", exc)
            return False

    # ------------------------------------------------------------------
    # Result conversion
    # ------------------------------------------------------------------

    def _result_to_evidence(self, result: Any) -> Any:
        """Convert an MVS SearchResult to a SecurityEvidence instance."""
        from minisweagent.security.metadata import detect_security_tags
        from minisweagent.security.models import SecurityEvidence

        file_path = str(result.file_path)
        try:
            file_path = Path(file_path).relative_to(self.project_root).as_posix()
        except ValueError:
            file_path = Path(file_path).as_posix()

        snippet = (result.content or "")[:800]
        tags = detect_security_tags(snippet, file_path)
        symbol = result.function_name or result.class_name or ""
        chunk_type = result.chunk_type or "code"
        name = Path(file_path).name
        summary = f"{chunk_type} in {name}" + (f" ({symbol})" if symbol else "")

        return SecurityEvidence(
            source="mvs",
            kind="chunk",
            summary=summary,
            file_path=file_path,
            symbol=symbol,
            line_start=result.start_line,
            line_end=result.end_line,
            snippet=snippet,
            score=float(result.similarity_score),
            tags=tags,
            metadata={
                "language": result.language,
                "chunk_type": chunk_type,
                "backend": "mvs",
            },
        )

    def get_last_operation_status(self, op_name: str) -> dict[str, Any] | None:
        status = self._last_operation_status.get(op_name)
        if status is None:
            return None
        return dict(status)

    def _record_operation_status(
        self,
        op_name: str,
        *,
        ok: bool,
        status: str,
        error: str = "",
        error_kind: str = "",
        fallback_used: bool = False,
        context: dict[str, Any] | None = None,
        result_count: int | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "backend": "mvs",
            "operation": op_name,
            "ok": ok,
            "status": status,
            "error": error,
            "error_kind": error_kind,
            "fallback_used": fallback_used,
        }
        if context:
            payload["context"] = dict(context)
            for key in (
                "detail",
                "traceback",
                "resolved_path",
                "requested_file_path",
                "file_exists",
                "raw_output_excerpt",
            ):
                value = context.get(key)
                if value not in (None, "", []):
                    payload[key] = value
        if result_count is not None:
            payload["result_count"] = int(result_count)
        self._last_operation_status[op_name] = payload
