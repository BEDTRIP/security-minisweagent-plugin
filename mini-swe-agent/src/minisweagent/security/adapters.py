"""Adapters for external security retrieval systems with safe fallbacks."""

from __future__ import annotations

import asyncio
import importlib
import sys
from pathlib import Path

from minisweagent.security.metadata import detect_security_tags, score_security_relevance
from minisweagent.security.models import SecurityEvidence

_TEXT_EXTENSIONS = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".js",
    ".json",
    ".jsx",
    ".md",
    ".php",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".sql",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".yaml",
    ".yml",
}


def default_workspace_root() -> Path:
    return Path(__file__).resolve().parents[4]


def ensure_repo_import_path(repo_path: Path, src_subdir: str = "src") -> bool:
    """Best-effort insertion of a sibling repository source path into sys.path."""
    src_path = repo_path / src_subdir
    if not src_path.exists():
        return False
    src_text = str(src_path)
    if src_text not in sys.path:
        sys.path.insert(0, src_text)
    return True


def infer_repo_path(name: str) -> Path:
    return default_workspace_root() / name


class BaseRetrievalAdapter:
    name = "base"

    def __init__(self, repo_path: Path | None = None):
        self.repo_path = repo_path

    def is_available(self) -> bool:
        return False

    async def search(self, query: str, project_root: Path, limit: int = 8) -> list[SecurityEvidence]:
        return []


class HeuristicCodeSearchAdapter(BaseRetrievalAdapter):
    """Local fallback retrieval with lightweight scoring and tagging."""

    name = "heuristic"

    def is_available(self) -> bool:
        return True

    async def search(self, query: str, project_root: Path, limit: int = 8) -> list[SecurityEvidence]:
        query_terms = {term.lower() for term in query.split() if len(term) > 2}
        results: list[SecurityEvidence] = []
        for path in project_root.rglob("*"):
            if (
                not path.is_file()
                or path.suffix.lower() not in _TEXT_EXTENSIONS
                or any(part.startswith(".") for part in path.parts)
            ):
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lowered = content.lower()
            matched_terms = [term for term in query_terms if term in lowered or term in path.name.lower()]
            risk_score = score_security_relevance(content, str(path))
            if not matched_terms and risk_score <= 0:
                continue
            snippet = _best_snippet(content, matched_terms)
            score = len(matched_terms) + risk_score
            results.append(
                SecurityEvidence(
                    source=self.name,
                    kind="chunk",
                    summary=f"Potentially relevant code in {path.name}",
                    file_path=str(path.relative_to(project_root)),
                    snippet=snippet,
                    score=score,
                    tags=detect_security_tags(snippet or content[:400], str(path)),
                    metadata={"matched_terms": matched_terms},
                )
            )
        results.sort(key=lambda item: item.score, reverse=True)
        return results[:limit]


class AciRetrievalAdapter(BaseRetrievalAdapter):
    """Best-effort adapter to the augmented-codebase-indexer package."""

    name = "aci"

    def is_available(self) -> bool:
        repo_path = self.repo_path or infer_repo_path("augmented-codebase-indexer")
        if not ensure_repo_import_path(repo_path):
            return False
        try:
            importlib.import_module("aci")
        except Exception:
            return False
        return True

    async def search(self, query: str, project_root: Path, limit: int = 8) -> list[SecurityEvidence]:
        # Full ACI service bootstrap is heavy and environment-specific.
        # For MVP we expose the repository as an available retrieval backend and
        # fall back to heuristic search while preserving source attribution.
        fallback = HeuristicCodeSearchAdapter()
        results = await fallback.search(query, project_root, limit=limit)
        for result in results:
            result.source = self.name
            result.metadata["backend"] = "heuristic_fallback"
        return results


class MvsKnowledgeGraphAdapter(BaseRetrievalAdapter):
    """Adapter to mcp-vector-search using real vector/hybrid search.

    Falls back to heuristic search only when mcp_vector_search is not
    installed or the project index does not yet exist.
    """

    name = "mvs"

    def __init__(
        self,
        repo_path: Path | None = None,
        *,
        mvs_mode: str = "",
        execution_env: object | None = None,
        container_repo_path: str = "/opt/mcp-vector-search",
        container_runtime_path: str = "/opt/mvs-python",
        container_python: str = "python3",
        bootstrap_timeout: int = 900,
        search_timeout: int = 180,
        mvs_server_host: str = "",
        mvs_server_port: int = 0,
        mvs_server_connect_timeout: float = 30.0,
    ):
        super().__init__(repo_path)
        self.mvs_mode = mvs_mode
        self.execution_env = execution_env
        self.container_repo_path = container_repo_path
        self.container_runtime_path = container_runtime_path
        self.container_python = container_python
        self.bootstrap_timeout = bootstrap_timeout
        self.search_timeout = search_timeout
        self.mvs_server_host = mvs_server_host
        self.mvs_server_port = mvs_server_port
        self.mvs_server_connect_timeout = mvs_server_connect_timeout

    def is_available(self) -> bool:
        if self.mvs_mode == "docker_exec":
            return self.execution_env is not None and hasattr(self.execution_env, "execute_internal")
        if self.mvs_mode == "rpc_server":
            return bool(self.mvs_server_host) and bool(self.mvs_server_port)
        repo_path = self.repo_path or infer_repo_path("mcp-vector-search")
        if not ensure_repo_import_path(repo_path):
            return False
        try:
            importlib.import_module("mcp_vector_search")
        except Exception:
            return False
        return True

    async def search(self, query: str, project_root: Path, limit: int = 8) -> list[SecurityEvidence]:
        from minisweagent.security.backends.mvs_client import create_mvs_client, mvs_host_project_root_available

        repo_path = self.repo_path or infer_repo_path("mcp-vector-search")
        client = create_mvs_client(
            project_root,
            mvs_repo_path=repo_path,
            mvs_mode=self.mvs_mode,
            execution_env=self.execution_env,
            container_repo_path=self.container_repo_path,
            container_runtime_path=self.container_runtime_path,
            container_python=self.container_python,
            bootstrap_timeout=self.bootstrap_timeout,
            search_timeout=self.search_timeout,
            mvs_server_host=self.mvs_server_host,
            mvs_server_port=self.mvs_server_port,
            mvs_server_connect_timeout=self.mvs_server_connect_timeout,
        )
        try:
            results = await client.search_code(query, limit=limit, search_mode="hybrid")
            if results:
                return results
        except Exception:
            pass
        # Fall back to heuristic when index is absent or search fails.
        if not mvs_host_project_root_available(project_root):
            return []
        fallback = HeuristicCodeSearchAdapter()
        heuristic = await fallback.search(query, project_root, limit=limit)
        for result in heuristic:
            result.source = self.name
            result.metadata["backend"] = "heuristic_fallback"
        return heuristic


async def search_with_adapters(
    query: str,
    project_root: Path,
    *,
    limit: int = 8,
    aci_repo_path: str = "",
    mvs_repo_path: str = "",
    mvs_mode: str = "",
    execution_env: object | None = None,
    mvs_container_repo_path: str = "/opt/mcp-vector-search",
    mvs_container_runtime_path: str = "/opt/mvs-python",
    mvs_container_python: str = "python3",
    mvs_bootstrap_timeout: int = 900,
    mvs_search_timeout: int = 180,
    mvs_server_host: str = "",
    mvs_server_port: int = 0,
    mvs_server_connect_timeout: float = 30.0,
) -> list[SecurityEvidence]:
    """Run retrieval across available adapters and merge evidence."""
    from minisweagent.security.backends.mvs_client import mvs_host_project_root_available

    adapters: list[BaseRetrievalAdapter] = [
        MvsKnowledgeGraphAdapter(
            Path(mvs_repo_path) if mvs_repo_path else None,
            mvs_mode=mvs_mode,
            execution_env=execution_env,
            container_repo_path=mvs_container_repo_path,
            container_runtime_path=mvs_container_runtime_path,
            container_python=mvs_container_python,
            bootstrap_timeout=mvs_bootstrap_timeout,
            search_timeout=mvs_search_timeout,
            mvs_server_host=mvs_server_host,
            mvs_server_port=mvs_server_port,
            mvs_server_connect_timeout=mvs_server_connect_timeout,
        ),
    ]
    if mvs_host_project_root_available(project_root):
        adapters = [
            AciRetrievalAdapter(Path(aci_repo_path) if aci_repo_path else None),
            *adapters,
            HeuristicCodeSearchAdapter(),
        ]
    tasks = [adapter.search(query, project_root, limit=limit) for adapter in adapters if adapter.is_available()]
    if not tasks:
        return []
    merged: dict[str, SecurityEvidence] = {}
    for results in await asyncio.gather(*tasks):
        for item in results:
            existing = merged.get(item.location_key)
            if existing is None or item.score > existing.score:
                merged[item.location_key] = item
            elif item.source not in existing.source:
                existing.source = f"{existing.source}+{item.source}"
    evidence = list(merged.values())
    evidence.sort(key=lambda item: item.score, reverse=True)
    return evidence[:limit]


def _best_snippet(content: str, matched_terms: list[str], *, max_lines: int = 12) -> str:
    if not content:
        return ""
    lines = content.splitlines()
    if not matched_terms:
        return "\n".join(lines[:max_lines])
    for idx, line in enumerate(lines):
        if any(term in line.lower() for term in matched_terms):
            start = max(0, idx - 2)
            end = min(len(lines), idx + max_lines - 2)
            return "\n".join(lines[start:end])
    return "\n".join(lines[:max_lines])
