"""Run MVS inside a Docker container via ``docker exec``."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any

from minisweagent.security.backends.mvs_client import MvsClient

logger = logging.getLogger("security.container_mvs_client")

_JSON_START = "__MSWEA_MVS_JSON_START__"
_JSON_END = "__MSWEA_MVS_JSON_END__"


class DockerExecMvsClient(MvsClient):
    """Container-backed MVS client using the existing DockerEnvironment."""

    def __init__(
        self,
        project_root: Path,
        *,
        execution_env: Any,
        mvs_repo_path: Path | None = None,
        container_repo_path: str = "/opt/mcp-vector-search",
        container_runtime_path: str = "/opt/mvs-python",
        python_bin: str = "python3",
        bootstrap_timeout: int = 900,
        search_timeout: int = 180,
    ) -> None:
        super().__init__(project_root, mvs_repo_path=mvs_repo_path)
        self.execution_env = execution_env
        container_root = getattr(getattr(execution_env, "config", None), "cwd", "")
        self.container_project_root = container_root or str(project_root).replace("\\", "/")
        self.container_repo_path = container_repo_path
        self.container_runtime_path = container_runtime_path
        self.container_repo_src = f"{container_repo_path.rstrip('/')}/src"
        self.container_runtime_python = f"{container_runtime_path.rstrip('/')}/bin/python"
        self.python_bin = python_bin
        self.bootstrap_timeout = bootstrap_timeout
        self.search_timeout = search_timeout
        self._bootstrap_ok: bool | None = None

    async def search_code(
        self,
        query: str,
        limit: int = 8,
        search_mode: str = "hybrid",
        file_extensions: list[str] | None = None,
        language: str | None = None,
    ) -> list[Any]:
        if not await self._ensure_bootstrap():
            self._record_operation_status(
                "search_code",
                ok=False,
                status="unavailable",
                error="bootstrap_failed",
                error_kind="bootstrap_failed",
                context={"query": query[:120], "limit": limit, "search_mode": search_mode, "language": language or ""},
            )
            return []
        payload = await self._invoke(
            self._search_code_script(
                query=query,
                limit=limit,
                search_mode=search_mode,
                language=language,
            ),
            timeout=self.search_timeout,
            op_name="search_code",
            context={"query": query[:120], "limit": limit, "search_mode": search_mode, "language": language or ""},
        )
        self._record_operation_status(
            "search_code",
            ok=bool(payload) and not bool((payload or {}).get("error")),
            status=str((payload or {}).get("status") or ("ready" if payload is not None else "error")),
            error=str((payload or {}).get("error") or ""),
            error_kind=str((payload or {}).get("error_kind") or ("command_failed" if (payload or {}).get("error") else "")),
            fallback_used=bool((payload or {}).get("fallback_used", False)),
            context={"query": query[:120], "limit": limit, "search_mode": search_mode, "language": language or ""},
            result_count=len((payload or {}).get("results", []) or []),
        )
        return self._payload_to_evidence(payload)

    async def search_similar(
        self,
        file_path: str,
        function_name: str | None = None,
        limit: int = 8,
    ) -> list[Any]:
        if not (function_name or "").strip():
            logger.info(
                "Skipping container MVS search_similar without function_name to avoid whole-file similarity queries: %s",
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
        if not await self._ensure_bootstrap():
            self._record_operation_status(
                "search_similar",
                ok=False,
                status="unavailable",
                error="bootstrap_failed",
                error_kind="bootstrap_failed",
                context={"file_path": file_path, "function_name": function_name or "", "limit": limit},
            )
            return []
        payload = await self._invoke(
            self._search_similar_script(
                file_path=file_path,
                function_name=function_name,
                limit=limit,
            ),
            timeout=self.search_timeout,
            op_name="search_similar",
            context={"file_path": file_path, "function_name": function_name or "", "limit": limit},
        )
        self._record_operation_status(
            "search_similar",
            ok=bool(payload) and not bool((payload or {}).get("error")),
            status=str((payload or {}).get("status") or ("ready" if payload is not None else "error")),
            error=str((payload or {}).get("error") or ""),
            error_kind=str((payload or {}).get("error_kind") or ("command_failed" if (payload or {}).get("error") else "")),
            fallback_used=bool((payload or {}).get("fallback_used", False)),
            context=self._operation_context(
                {"file_path": file_path, "function_name": function_name or "", "limit": limit},
                payload,
            ),
            result_count=len((payload or {}).get("results", []) or []),
        )
        return self._payload_to_evidence(payload)

    async def search_hybrid(
        self,
        query: str,
        limit: int = 8,
        strategies: list[str] | None = None,
    ) -> list[Any]:
        return await self.search_code(query, limit=limit, search_mode="hybrid")

    async def kg_query(
        self,
        entity: str,
        relationship: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        if not await self._ensure_bootstrap():
            return {"entity": entity, "relationship": relationship, "results": [], "error": "KG not available"}
        payload = await self._invoke(
            self._kg_query_script(
                entity=entity,
                relationship=relationship,
                limit=limit,
            )
        )
        return payload or {"entity": entity, "relationship": relationship, "results": [], "error": "KG not available"}

    async def trace_execution_flow(
        self,
        entry_point: str,
        depth: int = 3,
        direction: str = "outgoing",
    ) -> dict[str, Any]:
        if not await self._ensure_bootstrap():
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
        payload = await self._invoke(
            self._trace_script(
                entry_point=entry_point,
                depth=depth,
                direction=direction,
            )
        )
        return payload or {
            "entry": None,
            "nodes": [],
            "edges": [],
            "paths": [],
            "total_nodes": 0,
            "depth_reached": 0,
            "truncated": False,
            "error": "KG not available",
        }

    async def ensure_indexed(
        self,
        project_root: Path | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        if not await self._ensure_bootstrap():
            return {"ok": False, "error": "bootstrap_failed"}
        root = project_root or self.project_root
        payload = await self._invoke(
            self._ensure_indexed_script(project_root=root, force=force),
            timeout=self.bootstrap_timeout,
            op_name="ensure_indexed",
            context={"project_root": str(root), "force": force},
        )
        if not payload:
            return {"ok": False, "error": "missing_payload"}
        return payload

    async def _ensure_bootstrap(self) -> bool:
        if self._bootstrap_ok is not None:
            return self._bootstrap_ok
        if not hasattr(self.execution_env, "execute_internal"):
            logger.warning("Container MVS bootstrap unavailable: execution environment lacks execute_internal()")
            self._bootstrap_ok = False
            return False
        payload = await self._invoke(
            self._bootstrap_script(),
            timeout=self.bootstrap_timeout,
            op_name="bootstrap",
            context={"project_root": str(self.project_root)},
        )
        self._bootstrap_ok = bool(payload and payload.get("ok"))
        if not self._bootstrap_ok:
            detail = payload.get("error") if isinstance(payload, dict) else ""
            logger.warning("Container MVS bootstrap failed for %s%s", self.project_root, f": {detail}" if detail else "")
        return self._bootstrap_ok

    async def _invoke(
        self,
        script: str,
        *,
        timeout: int | None = None,
        op_name: str = "command",
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        command = (
            f"export PYTHONPATH={self.container_repo_src}:$PYTHONPATH; "
            f"if [ -x {self.container_runtime_python} ]; then "
            f"{self.container_runtime_python} - <<'PY'\n{script}\nPY\n"
            f"else {self.python_bin} - <<'PY'\n{script}\nPY\nfi"
        )
        result = await asyncio.to_thread(
            self.execution_env.execute_internal,
            command,
            self.container_project_root,
            timeout=timeout,
        )
        raw_output = result.get("output") or result.get("exception_info") or ""
        payload = self._extract_payload(raw_output)
        if result.get("returncode") != 0:
            payload = self._normalize_payload(
                payload,
                op_name=op_name,
                context=context,
                raw_output=raw_output,
                command_failed=True,
            execution_result=result,
            )
            context_bits = ", ".join(f"{key}={value!r}" for key, value in (context or {}).items() if value not in (None, ""))
            context_suffix = f" ({context_bits})" if context_bits else ""
            logger.warning(
                "Container MVS %s failed%s: %s",
                op_name,
                context_suffix,
                self._payload_error_message(payload),
            )
            return payload
        payload = self._normalize_payload(
            payload,
            op_name=op_name,
            context=context,
            raw_output=raw_output,
            command_failed=False,
            execution_result=result,
        )
        if payload.get("error") == "missing_json_payload":
            context_bits = ", ".join(f"{key}={value!r}" for key, value in (context or {}).items() if value not in (None, ""))
            context_suffix = f" ({context_bits})" if context_bits else ""
            logger.warning(
                "Container MVS %s returned success without JSON payload%s: %s",
                op_name,
                context_suffix,
                self._payload_error_message(payload),
            )
        return payload

    def _extract_payload(self, output: str) -> dict[str, Any] | None:
        start = output.rfind(_JSON_START)
        end = output.rfind(_JSON_END)
        if start == -1 or end == -1 or end <= start:
            return None
        raw = output[start + len(_JSON_START) : end].strip()
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            logger.warning("Failed to decode container MVS payload")
            return None

    def _normalize_payload(
        self,
        payload: dict[str, Any] | None,
        *,
        op_name: str,
        context: dict[str, Any] | None,
        raw_output: str,
        command_failed: bool,
        execution_result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        normalized = dict(payload or {})
        excerpt = self._output_excerpt(raw_output)
        timed_out = command_failed and self._is_timeout_result(execution_result)
        if not normalized:
            normalized = {
                "results": [],
                "error": self._timeout_error(execution_result) if timed_out else "missing_json_payload",
                "error_kind": "timeout" if timed_out else "missing_payload",
            }
        normalized.setdefault("backend", "mvs")
        normalized.setdefault("operation", op_name)
        normalized.setdefault("results", [])
        normalized.setdefault("raw_output_excerpt", excerpt)
        raw_error = self._raw_error_text(raw_output, execution_result)
        if raw_error:
            normalized.setdefault("raw_error", raw_error[:8000])
        normalized.setdefault("status", "timeout" if timed_out else "error" if command_failed or normalized.get("error") else "ready")
        normalized.setdefault(
            "error_kind",
            "timeout" if timed_out else "command_failed" if command_failed and normalized.get("error") else "",
        )
        if timed_out and not str(normalized.get("error") or "").strip():
            normalized["error"] = self._timeout_error(execution_result)
        detail = self._payload_detail(normalized, command_failed=command_failed)
        if detail:
            normalized.setdefault("detail", detail)
        error = str(normalized.get("error") or "").strip()
        if command_failed and detail and self._error_needs_detail(error) and not self._is_benign_runtime_noise(detail):
            normalized["error"] = f"{error.rstrip(': ')}: {detail}" if error else detail
        normalized.setdefault("ok", not bool(normalized.get("error")))
        if context:
            normalized.setdefault("request_context", dict(context))
        return normalized

    def _is_timeout_result(self, result: dict[str, Any] | None) -> bool:
        if not result:
            return False
        extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
        exception_type = str(extra.get("exception_type") or "").strip()
        if exception_type in {"TimeoutExpired", "TimeoutError"}:
            return True
        details = " ".join(
            str(part)
            for part in (
                result.get("exception_info") or "",
                extra.get("exception") or "",
                result.get("output") or "",
            )
            if part
        ).lower()
        return "timed out" in details or "timeoutexpired" in details

    def _raw_error_text(self, raw_output: str, result: dict[str, Any] | None) -> str:
        parts: list[str] = []
        if result:
            exception_info = str(result.get("exception_info") or "").strip()
            if exception_info:
                parts.append(exception_info)
            extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
            exception = str(extra.get("exception") or "").strip()
            if exception and exception not in parts:
                parts.append(exception)
        if raw_output.strip():
            parts.append(raw_output.strip())
        return "\n".join(parts)

    def _timeout_error(self, result: dict[str, Any] | None) -> str:
        if not result:
            return "TimeoutError"
        extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
        for value in (extra.get("exception"), result.get("exception_info")):
            text = str(value or "").strip()
            match = re.search(r"timed out after\s+([0-9.]+)\s+seconds", text, flags=re.IGNORECASE)
            if match:
                return f"TimeoutError: command timed out after {match.group(1)} seconds"
        return "TimeoutError"

    def _operation_context(
        self,
        base_context: dict[str, Any],
        payload: dict[str, Any] | None,
    ) -> dict[str, Any]:
        merged = dict(base_context)
        if not payload:
            return merged
        for key in (
            "requested_file_path",
            "resolved_path",
            "file_exists",
            "operation",
            "detail",
            "traceback",
        ):
            value = payload.get(key)
            if value not in (None, ""):
                merged[key] = value
        excerpt = payload.get("raw_output_excerpt")
        if excerpt:
            merged["raw_output_excerpt"] = excerpt
        return merged

    def _payload_error_message(self, payload: dict[str, Any]) -> str:
        parts: list[str] = []
        error = str(payload.get("error") or "").strip()
        if error:
            parts.append(error)
        resolved_path = str(payload.get("resolved_path") or "").strip()
        if resolved_path:
            parts.append(f"resolved_path={resolved_path}")
        if "file_exists" in payload:
            parts.append(f"file_exists={payload.get('file_exists')}")
        detail = str(payload.get("detail") or "").strip()
        if detail:
            parts.append(f"detail={detail}")
        excerpt = [
            str(item)
            for item in (payload.get("raw_output_excerpt") or [])
            if not self._is_benign_runtime_noise(str(item))
        ]
        if excerpt and str(payload.get("error_kind") or "") != "timeout":
            parts.append("output=" + " | ".join(excerpt[:2]))
        return "; ".join(parts) or "command failed"

    def _payload_detail(self, payload: dict[str, Any], *, command_failed: bool) -> str:
        detail = str(payload.get("detail") or "").strip()
        if detail:
            return detail[:240]
        traceback_text = str(payload.get("traceback") or "").strip()
        if traceback_text:
            for line in reversed(traceback_text.splitlines()):
                stripped = line.strip()
                if stripped:
                    return stripped[:240]
        if not command_failed:
            return ""
        error_kind = str(payload.get("error_kind") or "").strip()
        error = str(payload.get("error") or "").strip()
        if error_kind != "missing_payload" and not self._error_needs_detail(error):
            return ""
        excerpt = payload.get("raw_output_excerpt") or []
        for item in reversed(excerpt):
            stripped = str(item).strip()
            if stripped and not self._is_benign_runtime_noise(stripped):
                return stripped[:240]
        return ""

    def _error_needs_detail(self, error: str) -> bool:
        normalized = error.strip().lower()
        return normalized in {
            "",
            "similar search failed",
            "similar search failed:",
            "similar search failed: similar search failed",
            "similar search failed: similar search failed:",
        }

    def _output_excerpt(self, output: str, *, max_lines: int = 3) -> list[str]:
        excerpt: list[str] = []
        fallback: list[str] = []
        in_payload = False
        for raw_line in output.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped == _JSON_START:
                in_payload = True
                continue
            if stripped == _JSON_END:
                in_payload = False
                continue
            if in_payload:
                continue
            shortened = stripped[:240]
            fallback.append(shortened)
            if self._is_benign_runtime_noise(shortened):
                continue
            excerpt.append(shortened)
        return (excerpt or fallback)[-max_lines:]

    def _is_benign_runtime_noise(self, detail: str) -> bool:
        lowered = detail.lower()
        return (
            "cuda not available" in lowered
            or "using cpu backend" in lowered
            or "download.pytorch.org/whl/cu121" in lowered
            or "mmr reranking complete" in lowered
            or "selected 8 diverse results" in lowered
            or "cross-encoder reranked" in lowered
            or ("retrieved " in lowered and " vectors from " in lowered)
        )

    def _payload_to_evidence(self, payload: dict[str, Any] | None) -> list[Any]:
        results = (payload or {}).get("results", [])
        evidence = []
        root = PurePosixPath(self.container_project_root)
        for item in results:
            raw_path = item.get("file_path", "")
            try:
                raw_path = str(PurePosixPath(raw_path).relative_to(root))
            except ValueError:
                raw_path = str(PurePosixPath(raw_path))
            result = SimpleNamespace(
                content=item.get("content", ""),
                file_path=Path(raw_path),
                start_line=item.get("start_line"),
                end_line=item.get("end_line"),
                similarity_score=item.get("similarity_score", 0.0),
                function_name=item.get("function_name"),
                class_name=item.get("class_name"),
                language=item.get("language", ""),
                chunk_type=item.get("chunk_type", "code"),
            )
            evidence.append(self._result_to_evidence(result))
        return evidence

    def _bootstrap_script(self) -> str:
        return f"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tomllib

JSON_START = {_JSON_START!r}
JSON_END = {_JSON_END!r}
repo_path = pathlib.Path({self.container_repo_path!r})
repo_src = repo_path / "src"
runtime_path = pathlib.Path({self.container_runtime_path!r})
runtime_python = runtime_path / "bin" / "python"

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

def runtime_ready():
    try:
        if not runtime_python.exists():
            return False, "runtime python missing"
        probe = (
            "import sys; "
            f"sys.path.insert(0, {{str(repo_src)!r}}); "
            "import mcp_vector_search.core.factory; "
            "import mcp_vector_search.core.knowledge_graph"
        )
        result = subprocess.run(
            [str(runtime_python), "-c", probe],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            return False, (result.stderr or result.stdout).strip()
        return True, ""
    except Exception as exc:
        return False, str(exc)

def read_dependencies():
    pyproject = tomllib.loads((repo_path / "pyproject.toml").read_text(encoding="utf-8"))
    deps = list(pyproject.get("project", {{}}).get("dependencies", []))
    # torch is pulled transitively by sentence-transformers; preinstalling
    # a CPU-only build avoids pip selecting the massive CUDA wheel set.
    return [dep for dep in deps if not dep.startswith("torch")]

def pip_install(*packages, index_url=None):
    if not packages:
        return
    command = [
        str(runtime_python),
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-input",
    ]
    if index_url:
        command.extend(["--index-url", index_url])
    command.extend(packages)
    subprocess.check_call(command, stdout=sys.stderr, stderr=sys.stderr)

if not repo_path.exists():
    emit({{"ok": False, "error": f"mounted repo missing: {{repo_path}}"}})
    raise SystemExit(1)
if not repo_src.exists():
    emit({{"ok": False, "error": f"mounted repo src missing: {{repo_src}}"}})
    raise SystemExit(1)

ok, error = runtime_ready()
installed = False
if not ok:
    if runtime_path.exists() and not runtime_python.exists():
        shutil.rmtree(runtime_path, ignore_errors=True)
    if not runtime_python.exists():
        subprocess.check_call(
            [sys.executable, "-m", "venv", str(runtime_path)],
            stdout=sys.stderr,
            stderr=sys.stderr,
        )
    env = dict(os.environ)
    env["PIP_PROGRESS_BAR"] = "off"
    subprocess.check_call(
        [str(runtime_python), "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--upgrade", "pip"],
        stdout=sys.stderr,
        stderr=sys.stderr,
        env=env,
    )
    try:
        subprocess.check_call(
            [
                str(runtime_python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                "--index-url",
                "https://download.pytorch.org/whl/cpu",
                "torch",
            ],
            stdout=sys.stderr,
            stderr=sys.stderr,
            env=env,
        )
    except subprocess.CalledProcessError:
        # Fall back to dependency resolution from the default index if CPU wheels
        # are unavailable for the runtime/platform combination.
        pass
    pip_install(*read_dependencies())
    installed = True
    ok, error = runtime_ready()

if not ok:
    emit({{"ok": False, "error": error}})
    raise SystemExit(1)

emit(
    {{
        "ok": True,
        "installed": installed,
        "repo_path": str(repo_path),
        "runtime_path": str(runtime_path),
        "runtime_python": str(runtime_python),
    }}
)
""".strip()

    def _ensure_indexed_script(self, *, project_root: Path, force: bool) -> str:
        return f"""
import asyncio
import json
from pathlib import Path
import traceback

from mcp_vector_search.core.factory import ComponentFactory
from mcp_vector_search.core.project import ProjectManager

JSON_START = {_JSON_START!r}
JSON_END = {_JSON_END!r}
project_root = Path({self.container_project_root!r})
force = {force!r}

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

async def main():
    try:
        manager = ProjectManager(project_root)
        if not manager.is_initialized():
            manager.initialize()
        bundle = await ComponentFactory.create_standard_components(
            project_root=project_root,
            include_search_engine=False,
            include_auto_indexer=False,
        )
        result = await bundle.indexer.index_project(force_reindex=force, show_progress=False)
        emit({{
            "ok": result.status in ("success", "partial"),
            "status": result.status,
            "files_processed": int(result.files_processed),
            "chunks_indexed": int(result.chunks_indexed),
        }})
    except Exception as exc:
        emit({{"ok": False, "error": str(exc)}})
        raise SystemExit(1)

asyncio.run(main())
""".strip()

    def _search_code_script(
        self,
        *,
        query: str,
        limit: int,
        search_mode: str,
        language: str | None,
    ) -> str:
        return f"""
import asyncio
import json
import traceback
from pathlib import Path

from mcp_vector_search.core.factory import ComponentFactory
from mcp_vector_search.core.search import SearchMode

JSON_START = {_JSON_START!r}
JSON_END = {_JSON_END!r}
project_root = Path({self.container_project_root!r})
query = {query!r}
limit = {limit!r}
search_mode = {search_mode!r}
language = {language!r}

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

def serialize_result(result):
    return {{
        "content": result.content or "",
        "file_path": str(result.file_path),
        "start_line": result.start_line,
        "end_line": result.end_line,
        "similarity_score": float(result.similarity_score),
        "function_name": result.function_name,
        "class_name": result.class_name,
        "language": result.language,
        "chunk_type": result.chunk_type,
    }}

async def main():
    try:
        bundle = await ComponentFactory.create_standard_components(
            project_root=project_root,
            include_search_engine=True,
            include_auto_indexer=False,
            enable_auto_reindex=False,
        )
        mode_map = {{
            "vector": SearchMode.VECTOR,
            "bm25": SearchMode.BM25,
            "hybrid": SearchMode.HYBRID,
        }}
        filters = {{}}
        if language:
            filters["language"] = language
        results = await bundle.search_engine.search(
            query=query,
            limit=limit,
            filters=filters or None,
            search_mode=mode_map.get(search_mode, SearchMode.HYBRID),
        )
        emit({{"results": [serialize_result(item) for item in results]}})
    except Exception as exc:
        emit({{"results": [], "error": str(exc), "traceback": traceback.format_exc()}})
        raise SystemExit(1)

asyncio.run(main())
""".strip()

    def _search_similar_script(
        self,
        *,
        file_path: str,
        function_name: str | None,
        limit: int,
    ) -> str:
        return f"""
import asyncio
import json
from pathlib import Path
import traceback

from mcp_vector_search.core.factory import ComponentFactory

JSON_START = {_JSON_START!r}
JSON_END = {_JSON_END!r}
project_root = Path({self.container_project_root!r})
file_path = {file_path!r}
function_name = {function_name!r}
limit = {limit!r}

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

def serialize_result(result):
    return {{
        "content": result.content or "",
        "file_path": str(result.file_path),
        "start_line": result.start_line,
        "end_line": result.end_line,
        "similarity_score": float(result.similarity_score),
        "function_name": result.function_name,
        "class_name": result.class_name,
        "language": result.language,
        "chunk_type": result.chunk_type,
    }}

async def main():
    resolved_path = project_root / file_path
    try:
        bundle = await ComponentFactory.create_standard_components(
            project_root=project_root,
            include_search_engine=True,
            include_auto_indexer=False,
            enable_auto_reindex=False,
        )
        results = await bundle.search_engine.search_similar(
            file_path=resolved_path,
            function_name=function_name,
            limit=limit,
        )
        emit({{
            "results": [serialize_result(item) for item in results],
            "requested_file_path": file_path,
            "resolved_path": str(resolved_path),
            "file_exists": resolved_path.exists(),
            "function_name": function_name,
            "limit": limit,
        }})
    except Exception as exc:
        error = str(exc)
        if not error.startswith("Similar search failed:"):
            error = f"Similar search failed: {{error}}"
        emit({{
            "results": [],
            "error": error,
            "requested_file_path": file_path,
            "resolved_path": str(resolved_path),
            "file_exists": resolved_path.exists(),
            "function_name": function_name,
            "limit": limit,
            "traceback": traceback.format_exc(),
        }})
        raise SystemExit(1)

asyncio.run(main())
""".strip()

    def _kg_query_script(
        self,
        *,
        entity: str,
        relationship: str | None,
        limit: int,
    ) -> str:
        return f"""
import asyncio
import json
from pathlib import Path

from mcp_vector_search.core.knowledge_graph import KnowledgeGraph

JSON_START = {_JSON_START!r}
JSON_END = {_JSON_END!r}
project_root = Path({self.container_project_root!r})
entity = {entity!r}
relationship = {relationship!r}
limit = {limit!r}

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

async def main():
    try:
        kg = KnowledgeGraph(project_root / ".mcp-vector-search" / "knowledge_graph")
        await kg.initialize()
        if relationship in ("calls", "called_by"):
            calls = await kg.get_call_graph(entity)
            target_dir = "calls" if relationship == "calls" else "called_by"
            results = [item for item in calls if item.get("direction") == target_dir]
        elif relationship in ("inherits", "inherited_by"):
            hierarchy = await kg.get_inheritance_tree(entity)
            rel_map = {{"inherits": "parent", "inherited_by": "child"}}
            results = [item for item in hierarchy if item.get("relation") == rel_map[relationship]]
        elif relationship in ("imports", "imported_by", "contains", "contained_by"):
            results = await kg.find_related(entity, max_hops=1)
        else:
            results = await kg.find_related(entity, max_hops=2)
        emit({{"entity": entity, "relationship": relationship, "results": results[:limit]}})
    except Exception as exc:
        emit({{"entity": entity, "relationship": relationship, "results": [], "error": str(exc)}})
        raise SystemExit(1)

asyncio.run(main())
""".strip()

    def _trace_script(
        self,
        *,
        entry_point: str,
        depth: int,
        direction: str,
    ) -> str:
        return f"""
import asyncio
import json
from pathlib import Path

from mcp_vector_search.core.knowledge_graph import KnowledgeGraph

JSON_START = {_JSON_START!r}
JSON_END = {_JSON_END!r}
project_root = Path({self.container_project_root!r})
entry_point = {entry_point!r}
depth = {depth!r}
direction = {direction!r}

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

async def main():
    try:
        kg = KnowledgeGraph(project_root / ".mcp-vector-search" / "knowledge_graph")
        await kg.initialize()
        result = await kg.trace_execution_flow(
            entry_point=entry_point,
            depth=depth,
            direction=direction,
        )
        emit(result)
    except Exception as exc:
        emit({{
            "entry": None,
            "nodes": [],
            "edges": [],
            "paths": [],
            "total_nodes": 0,
            "depth_reached": 0,
            "truncated": False,
            "error": str(exc),
        }})
        raise SystemExit(1)

asyncio.run(main())
""".strip()
