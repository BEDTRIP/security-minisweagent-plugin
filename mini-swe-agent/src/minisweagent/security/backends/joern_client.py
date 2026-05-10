"""Joern client factory and host-side helpers for trace analysis."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger("security.joern_client")
_JSON_START = "__MSWEA_JOERN_JSON_START__"
_JSON_END = "__MSWEA_JOERN_JSON_END__"
_OVERLAY_FAILURE_MARKERS = (
    "ReachingDefPass failed",
    "Applying default overlays",
    "OssDataFlow.create",
)
_DATAFLOW_OPERATIONS = {"dataflow_slice", "trace_taint_flow"}


def create_joern_client(
    project_root: Path,
    *,
    joern_mode: str = "",
    joern_language: str = "",
    execution_env: Any = None,
    container_runtime_path: str = "/opt/joern",
    container_cache_path: str = "/opt/joern-cache",
    bootstrap_timeout: int = 900,
    query_timeout: int = 180,
) -> Any:
    """Create the appropriate Joern client for host or container execution."""
    if joern_mode == "docker_exec" and execution_env is not None:
        from minisweagent.security.backends.container_joern_client import DockerExecJoernClient

        return DockerExecJoernClient(
            project_root,
            execution_env=execution_env,
            joern_language=joern_language,
            container_runtime_path=container_runtime_path,
            container_cache_path=container_cache_path,
            bootstrap_timeout=bootstrap_timeout,
            query_timeout=query_timeout,
        )
    return JoernClient(project_root, query_timeout=query_timeout, joern_language=joern_language)


class JoernClient:
    """Thin wrapper for Joern CLI with safe fallbacks on failure."""

    def __init__(self, project_root: Path, *, query_timeout: int = 180, joern_language: str = "") -> None:
        self.project_root = project_root
        self.query_timeout = query_timeout
        self.joern_language = joern_language
        self._cached_index_status: dict[str, Any] | None = None
        self._index_status: dict[str, Any] | None = None
        self._last_operation_status: dict[str, dict[str, Any]] = {}

    @classmethod
    def is_available(cls) -> bool:
        return bool(shutil.which("joern") and shutil.which("joern-parse"))

    async def ensure_indexed(self, project_root: Path, *, force: bool = False) -> dict[str, Any]:
        if self._cached_index_status is not None and not force:
            return self._cached_index_status
        if not self.is_available():
            result = {
                "ok": False,
                "status": "unavailable",
                "error": "joern_not_installed",
                "error_kind": "runtime_missing",
                "fallback_used": True,
            }
            self._cached_index_status = result
            self._index_status = dict(result)
            self._record_operation_status("ensure_indexed", result)
            return result
        cache_root = project_root / ".mini-swe-agent" / "joern"
        cache_root.mkdir(parents=True, exist_ok=True)
        cpg_path = cache_root / f"{_project_cache_key(project_root)}.cpg.bin"
        metadata_path = cpg_path.with_suffix(".meta.json")
        expected_cache_meta = _joern_cache_metadata(
            project_root=str(project_root),
            requested_language=self.joern_language,
        )
        cached_meta = _read_cache_metadata(metadata_path)
        cache_matches = cpg_path.exists() and cached_meta == expected_cache_meta
        should_rebuild = force or not cpg_path.exists() or not cache_matches
        was_cached = cpg_path.exists() and not should_rebuild
        if should_rebuild:
            _remove_if_exists(cpg_path)
            _remove_if_exists(metadata_path)
            parse_command = ["joern-parse", str(project_root)]
            if self.joern_language:
                parse_command.extend(["--language", self.joern_language])
            parse_command.extend(["--output", str(cpg_path)])
            try:
                result = await asyncio.to_thread(
                    subprocess.run,
                    parse_command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=max(self.query_timeout, 300),
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("Joern indexing failed: %s", exc)
                result = _normalize_joern_failure(str(exc), op_name="ensure_indexed", phase="parse")
                self._cached_index_status = result
                self._index_status = dict(result)
                self._record_operation_status("ensure_indexed", result)
                return result
            if result.returncode != 0:
                detail = _combine_joern_output(result.stdout, result.stderr)
                logger.warning("Joern indexing failed: %s", detail)
                failure = _normalize_joern_failure(detail, op_name="ensure_indexed", phase="parse")
                self._cached_index_status = failure
                self._index_status = dict(failure)
                self._record_operation_status("ensure_indexed", failure)
                return failure
            metadata_path.write_text(json.dumps(expected_cache_meta), encoding="utf-8")
        stats = await self._collect_index_stats(cpg_path)
        if not stats.get("stats_ok"):
            failure = _normalize_joern_failure(
                str(stats.get("stats_error") or "joern index is not queryable").strip(),
                op_name="ensure_indexed",
                phase="cpg_load",
            )
            failure.update(
                {
                    "cpg_path": str(cpg_path),
                    "cache_key": _project_cache_key(project_root),
                    "cached": was_cached,
                    "stats_ok": False,
                    "stats_error": str(stats.get("stats_error") or "").strip(),
                    "health_ok": False,
                    "health_phase": str(stats.get("health_phase") or "cpg_load"),
                    "requested_language": self.joern_language,
                }
            )
            self._cached_index_status = failure
            self._index_status = dict(failure)
            self._record_operation_status("ensure_indexed", failure)
            return failure
        if stats.get("empty_graph"):
            failure = {
                **stats,
                "backend": "joern",
                "found": False,
                "results": [],
                "paths": [],
                "ok": False,
                "status": "degraded",
                "error": "joern indexed CPG is structurally empty; likely wrong frontend selection",
                "error_kind": "empty_graph",
                "fallback_used": True,
                "operation": "ensure_indexed",
                "phase": "empty_graph",
                "health_ok": False,
                "health_phase": "empty_graph",
                "detail": _summarize_empty_graph_detail(
                    requested_language=self.joern_language,
                    detected_language=str(stats.get("language", "") or ""),
                ),
                "cpg_path": str(cpg_path),
                "cache_key": _project_cache_key(project_root),
                "cached": was_cached,
                "requested_language": self.joern_language,
            }
            self._cached_index_status = failure
            self._index_status = dict(failure)
            self._record_operation_status("ensure_indexed", failure)
            return failure
        index_status = {
            "ok": True,
            "status": "ready",
            "cpg_path": str(cpg_path),
            "cache_key": _project_cache_key(project_root),
            "cached": was_cached,
            "fallback_used": bool(stats.get("joern_load_mode") == "structural_only"),
            "health_ok": bool(stats.get("stats_ok", True)),
            "health_phase": "queryable",
            "requested_language": self.joern_language,
            "joern_structural_ok": bool(stats.get("joern_structural_ok", True)),
            "joern_dataflow_ok": bool(stats.get("joern_dataflow_ok", True)),
            "joern_load_mode": str(stats.get("joern_load_mode", "full")),
            **stats,
        }
        if index_status.get("joern_load_mode") == "structural_only":
            index_status["status"] = "degraded"
            index_status["error"] = "joern default overlays failed; continuing with structural-only queries"
            index_status["error_kind"] = "overlay_failure"
            index_status["detail"] = "default overlays/dataflow unavailable; structural Joern queries remain enabled"
        self._cached_index_status = index_status
        self._index_status = dict(index_status)
        self._record_operation_status("ensure_indexed", self._cached_index_status)
        return self._cached_index_status

    async def dataflow_slice(
        self,
        *,
        file_path: str = "",
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        direction: str = "forward",
        depth: int = 3,
    ) -> dict[str, Any]:
        query = _joern_query_template(
            cpg_var="cpg",
            query_body=f"""
val nodes = if ("{_esc(symbol)}".nonEmpty) {{
  cpg.identifier.name("{_esc(symbol)}").l
}} else {{
  cpg.file.name(".*{_esc(file_path)}").ast.isCall.lineNumberGte({line_start or 1}).lineNumberLte({line_end or line_start or 1}).l
}}
val results = nodes.take({max(depth, 1) * 5}).map(n => Map(
  "code" -> Option(n.code).getOrElse(""),
  "line" -> _lineInt(n.lineNumber),
  "method" -> Option(n.method.name.headOption.getOrElse("")),
  "label" -> n.label
))
println(ujson.write(Map("backend" -> "joern", "direction" -> "{_esc(direction)}", "results" -> results)))
""",
        )
        return await self._run_query(query, op_name="dataflow_slice")

    async def trace_taint_flow(
        self,
        *,
        source_symbol: str = "",
        sink_symbol: str = "",
        file_path: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        depth: int = 4,
    ) -> dict[str, Any]:
        query = _joern_query_template(
            cpg_var="cpg",
            query_body=f"""
val sources = if ("{_esc(source_symbol)}".nonEmpty) cpg.identifier.name("{_esc(source_symbol)}").l else cpg.call.name(".*").lineNumberGte({line_start or 1}).lineNumberLte({line_end or line_start or 1}).l
val sinks = if ("{_esc(sink_symbol)}".nonEmpty) cpg.call.name(".*{_esc(sink_symbol)}.*").l else cpg.call.name(".*").l
val paths = sources.take({max(depth, 1)}).flatMap(src => sinks.take({max(depth, 1)}).map(sink => Map(
  "source" -> Option(src.code).getOrElse(""),
  "sink" -> Option(sink.code).getOrElse(""),
  "source_line" -> _lineInt(src.lineNumber),
  "sink_line" -> _lineInt(sink.lineNumber)
)))
println(ujson.write(Map("backend" -> "joern", "paths" -> paths, "source_symbol" -> "{_esc(source_symbol)}", "sink_symbol" -> "{_esc(sink_symbol)}")))
""",
        )
        return await self._run_query(query, op_name="trace_taint_flow")

    async def find_reachable_sinks(
        self,
        *,
        symbol: str = "",
        file_path: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        query = _joern_query_template(
            cpg_var="cpg",
            query_body=f"""
val sinks = cpg.call.name(".*(exec|system|query|write|send|open|eval).*").take({max(limit, 1)}).map(n => Map(
  "code" -> Option(n.code).getOrElse(""),
  "line" -> _lineInt(n.lineNumber),
  "method" -> Option(n.method.name.headOption.getOrElse("")),
  "file" -> Option(n.file.name.headOption.getOrElse(""))
)).l
println(ujson.write(Map("backend" -> "joern", "symbol" -> "{_esc(symbol)}", "file_path" -> "{_esc(file_path)}", "results" -> sinks)))
""",
        )
        return await self._run_query(query, op_name="find_reachable_sinks")

    async def find_control_dependencies(
        self,
        *,
        file_path: str,
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        query = _joern_query_template(
            cpg_var="cpg",
            query_body=f"""
val controls = cpg.controlStructure
  .where(_.file.name(".*{_esc(file_path)}"))
  .lineNumberGte({line_start or 1})
  .lineNumberLte({max(line_end or line_start or 1, line_start or 1) + 25})
  .filter(n => "{_esc(symbol)}".isEmpty || Option(n.code).getOrElse("").matches(".*{_esc(symbol)}.*"))
  .take({max(limit, 1)})
  .map(n => Map(
  "code" -> Option(n.code).getOrElse(""),
  "line" -> _lineInt(n.lineNumber),
  "type" -> n.controlStructureType
)).l
println(ujson.write(Map("backend" -> "joern", "results" -> controls)))
""",
        )
        return await self._run_query(query, op_name="find_control_dependencies")

    async def find_error_paths(
        self,
        *,
        file_path: str = "",
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        query = _joern_query_template(
            cpg_var="cpg",
            query_body=f"""
val errors = cpg.call.code(".*(throw|panic|abort|return .*ERROR|goto fail|raise).*").take({max(limit, 1)}).map(n => Map(
  "code" -> Option(n.code).getOrElse(""),
  "line" -> _lineInt(n.lineNumber),
  "method" -> Option(n.method.name.headOption.getOrElse("")),
  "file" -> Option(n.file.name.headOption.getOrElse(""))
)).l
println(ujson.write(Map("backend" -> "joern", "results" -> errors, "symbol" -> "{_esc(symbol)}", "file_path" -> "{_esc(file_path)}")))
""",
        )
        return await self._run_query(query, op_name="find_error_paths")

    async def _run_query(self, query_script: str, *, op_name: str = "query") -> dict[str, Any]:
        index_status = await self.ensure_indexed(self.project_root)
        if index_status.get("joern_dataflow_ok") is False and op_name in _DATAFLOW_OPERATIONS:
            failure = {
                "backend": "joern",
                "found": False,
                "results": [],
                "paths": [],
                "status": "unavailable",
                "error": "joern dataflow overlays are unavailable; structural-only Joern mode is active",
                "error_kind": "dataflow_unavailable",
                "fallback_used": True,
                "ok": False,
                "joern_structural_ok": True,
                "joern_dataflow_ok": False,
                "joern_load_mode": str(index_status.get("joern_load_mode", "structural_only")),
            }
            self._record_operation_status(op_name, failure)
            return failure
        if not index_status.get("ok"):
            failure = {
                "backend": "joern",
                "found": False,
                "results": [],
                "paths": [],
                "status": index_status.get("status", "error"),
                "error": index_status.get("error", ""),
                "error_kind": index_status.get("error_kind", "command_failed"),
                "fallback_used": bool(index_status.get("fallback_used", False)),
                "ok": False,
            }
            self._record_operation_status(op_name, failure)
            return failure
        script_path = Path(index_status["cpg_path"]).with_suffix(".sc")
        script_path.write_text(
            query_script
            .replace("__CPG_PATH__", _esc(index_status["cpg_path"]))
            .replace("__MSWEA_ENHANCE__", "false" if index_status.get("joern_load_mode") == "structural_only" else "true"),
            encoding="utf-8",
        )
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                ["joern", "--script", str(script_path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=self.query_timeout,
            )
        except Exception as exc:  # noqa: BLE001
            failure = _normalize_joern_failure(str(exc), op_name=op_name)
            self._record_operation_status(op_name, failure)
            self._absorb_index_capability(failure)
            return failure
        if result.returncode != 0:
            detail = _combine_joern_output(result.stdout, result.stderr)
            failure = _normalize_joern_failure(detail, op_name=op_name)
            self._record_operation_status(op_name, failure)
            self._absorb_index_capability(failure)
            return failure
        output = _combine_joern_output(result.stdout, result.stderr)
        payload = _extract_json_payload(output)
        if payload is None:
            failure = _missing_payload_failure(output, op_name=op_name)
            logger.warning(
                "Joern %s returned success without JSON payload: %s",
                op_name,
                " | ".join(failure.get("error_excerpt") or [failure["error"]]),
            )
            self._record_operation_status(op_name, failure)
            self._absorb_index_capability(failure)
            return failure
        payload.setdefault("backend", "joern")
        payload.setdefault("results", [])
        payload.setdefault("paths", [])
        payload["found"] = bool(payload.get("results") or payload.get("paths"))
        payload.setdefault("fallback_used", False)
        payload.setdefault("status", "ready")
        payload.setdefault("ok", payload["found"] or payload.get("status") == "ready")
        payload.setdefault("operation", op_name)
        payload.setdefault("joern_structural_ok", bool(index_status.get("joern_structural_ok", payload.get("ok", False))))
        payload.setdefault("joern_dataflow_ok", bool(index_status.get("joern_dataflow_ok", payload.get("ok", False))))
        payload.setdefault("joern_load_mode", str(index_status.get("joern_load_mode", "full" if payload.get("ok") else "")))
        self._record_operation_status(op_name, payload)
        return payload

    async def _collect_index_stats(self, cpg_path: Path) -> dict[str, Any]:
        def _stats_query(load_mode: str) -> str:
            return _joern_query_template(
                cpg_var="cpg",
                enhance=load_mode != "structural_only",
                query_body="""
val fileCount = cpg.file.name.l.filter(name => name.nonEmpty && !name.startsWith("<")).distinct.size
val methodCount = cpg.method.name.l.filter(name => name.nonEmpty && !name.startsWith("<")).size
val callCount = cpg.call.l.size
val language = cpg.metaData.language.l.headOption.getOrElse("")
val root = cpg.metaData.root.l.headOption.getOrElse("")
val hash = cpg.metaData.hash.l.headOption.getOrElse("")
val payload = ujson.Obj(
  "file_count" -> ujson.Num(fileCount.toDouble),
  "method_count" -> ujson.Num(methodCount.toDouble),
  "call_count" -> ujson.Num(callCount.toDouble),
  "language" -> ujson.Str(language),
  "root" -> ujson.Str(root),
  "hash" -> ujson.Str(hash)
)
println(ujson.write(payload, 0))
""",
            )
        query = _stats_query("full")
        script_path = cpg_path.with_suffix(".stats.sc")
        script_path.write_text(query.replace("__CPG_PATH__", _esc(str(cpg_path))), encoding="utf-8")
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                ["joern", "--script", str(script_path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=self.query_timeout,
            )
        except Exception as exc:  # noqa: BLE001
            return {"stats_ok": False, "stats_error": str(exc), "health_phase": "cpg_load"}
        if result.returncode != 0:
            detail = _combine_joern_output(result.stdout, result.stderr)
            if _looks_like_overlay_failure(detail):
                structural_query = _stats_query("structural_only")
                script_path.write_text(structural_query.replace("__CPG_PATH__", _esc(str(cpg_path))), encoding="utf-8")
                try:
                    fallback = await asyncio.to_thread(
                        subprocess.run,
                        ["joern", "--script", str(script_path)],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=self.query_timeout,
                    )
                except Exception as exc:  # noqa: BLE001
                    return {"stats_ok": False, "stats_error": f"{detail}\n{exc}", "health_phase": "cpg_load"}
                if fallback.returncode == 0:
                    payload = _extract_json_payload(_combine_joern_output(fallback.stdout, fallback.stderr))
                    if payload is not None:
                        return {
                            "stats_ok": True,
                            "file_count": int(payload.get("file_count", 0) or 0),
                            "method_count": int(payload.get("method_count", 0) or 0),
                            "call_count": int(payload.get("call_count", 0) or 0),
                            "language": str(payload.get("language", "") or ""),
                            "root": str(payload.get("root", "") or ""),
                            "hash": str(payload.get("hash", "") or ""),
                            "empty_graph": (
                                int(payload.get("file_count", 0) or 0) == 0
                                and int(payload.get("method_count", 0) or 0) == 0
                                and int(payload.get("call_count", 0) or 0) == 0
                            ),
                            "health_phase": "queryable",
                            "joern_structural_ok": True,
                            "joern_dataflow_ok": False,
                            "joern_load_mode": "structural_only",
                            "overlay_error": detail,
                        }
            return {"stats_ok": False, "stats_error": detail, "health_phase": "cpg_load"}
        payload = _extract_json_payload(_combine_joern_output(result.stdout, result.stderr))
        if payload is None:
            return {"stats_ok": False, "stats_error": "missing_stats_payload", "health_phase": "cpg_load"}
        return {
            "stats_ok": True,
            "file_count": int(payload.get("file_count", 0) or 0),
            "method_count": int(payload.get("method_count", 0) or 0),
            "call_count": int(payload.get("call_count", 0) or 0),
            "language": str(payload.get("language", "") or ""),
            "root": str(payload.get("root", "") or ""),
            "hash": str(payload.get("hash", "") or ""),
            "empty_graph": (
                int(payload.get("file_count", 0) or 0) == 0
                and int(payload.get("method_count", 0) or 0) == 0
                and int(payload.get("call_count", 0) or 0) == 0
            ),
            "health_phase": "queryable",
            "joern_structural_ok": True,
            "joern_dataflow_ok": True,
            "joern_load_mode": "full",
        }

    def get_last_operation_status(self, op_name: str) -> dict[str, Any] | None:
        status = self._last_operation_status.get(op_name)
        if status is None:
            return None
        return dict(status)

    def _record_operation_status(self, op_name: str, payload: dict[str, Any]) -> None:
        self._last_operation_status[op_name] = {
            "backend": "joern",
            "operation": op_name,
            "ok": bool(payload.get("ok", False)),
            "status": str(payload.get("status", "")),
            "error": str(payload.get("error", "")),
            "error_kind": str(payload.get("error_kind", "")),
            "phase": str(payload.get("phase") or payload.get("health_phase") or ""),
            "detail": str(payload.get("detail", "")),
            "fallback_used": bool(payload.get("fallback_used", False)),
            "result_count": len(payload.get("results", []) or payload.get("paths", []) or []),
        }

    def _absorb_index_capability(self, failure: dict[str, Any]) -> None:
        """Mirror query-time overlay verdict into ``_index_status``.

        Symmetric to the container client helper.  Once a query proves the
        CPG cannot apply dataflow overlays, future ``dataflow_slice`` /
        ``trace_taint_flow`` invocations short-circuit via
        ``index_status["joern_dataflow_ok"] is False`` instead of repeatedly
        spawning the same broken Joern script.
        """
        if failure.get("error_kind") != "overlay_failure":
            return
        if "joern_dataflow_ok" not in failure:
            return
        if self._index_status is None:
            self._index_status = {}
        self._index_status["joern_dataflow_ok"] = bool(failure.get("joern_dataflow_ok", False))
        if "joern_structural_ok" in failure:
            existing = self._index_status.get("joern_structural_ok")
            if not existing:
                self._index_status["joern_structural_ok"] = bool(failure.get("joern_structural_ok"))
        load_mode = failure.get("joern_load_mode") or "structural_only"
        self._index_status["joern_load_mode"] = str(load_mode)
        if self._cached_index_status is not None:
            self._cached_index_status = dict(self._index_status)


def _project_cache_key(project_root: Path) -> str:
    return hashlib.sha256(str(project_root).encode("utf-8")).hexdigest()[:16]


def _extract_json_payload(output: str) -> dict[str, Any] | None:
    if _JSON_START in output and _JSON_END in output:
        payload = output.split(_JSON_START, 1)[1].split(_JSON_END, 1)[0].strip()
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            pass

    stripped = output.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass

    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue

    first = output.find("{")
    last = output.rfind("}")
    if first != -1 and last != -1 and last > first:
        candidate = output[first : last + 1].strip()
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            return None
    return None


def _esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _combine_joern_output(stdout: str | None, stderr: str | None) -> str:
    parts = [part.strip() for part in (stdout or "", stderr or "") if part and part.strip()]
    return "\n".join(parts)


def _summarize_empty_graph_detail(*, requested_language: str = "", detected_language: str = "") -> str:
    detail = "indexed CPG returned zero files, methods, and calls"
    if requested_language or detected_language:
        detail += f" (requested={requested_language or 'auto'}, detected={detected_language or 'unknown'})"
    return detail


def _joern_cache_metadata(*, project_root: str, requested_language: str) -> dict[str, Any]:
    return {
        "cache_version": 1,
        "project_root": project_root,
        "requested_language": requested_language,
    }


def _read_cache_metadata(path: Path) -> dict[str, Any] | None:
    try:
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _remove_if_exists(path: Path) -> None:
    try:
        if path.exists():
            os.remove(path)
    except OSError:
        pass


def _normalize_joern_failure(detail: str, *, op_name: str = "command", phase: str = "") -> dict[str, Any]:
    error = _summarize_joern_error(detail)
    status = "error"
    phase_name = phase or ("query" if op_name != "ensure_indexed" else "parse")
    error_kind = "query_failure" if phase_name == "query" else "parse_failure"
    fallback_used = False
    overlay_failure = _looks_like_overlay_failure(detail)
    if overlay_failure:
        status = "degraded"
        error_kind = "overlay_failure"
        fallback_used = True
        if phase_name == "cpg_load":
            error = "joern default overlays failed while loading the indexed CPG; falling back to non-Joern analysis"
        elif phase_name == "query":
            error = "joern default overlays failed during query-time CPG load; falling back to non-Joern analysis"
        else:
            error = "joern default overlays failed during CPG creation; falling back to non-Joern analysis"
    elif phase_name == "cpg_load":
        error_kind = "cpg_load_failure"
    failure: dict[str, Any] = {
        "backend": "joern",
        "found": False,
        "results": [],
        "paths": [],
        "status": status,
        "error": error,
        "error_kind": error_kind,
        "fallback_used": fallback_used,
        "ok": False,
        "operation": op_name,
        "phase": phase_name,
        "detail": detail[:240],
        "error_excerpt": _build_joern_output_excerpt(detail),
    }
    # Surface concrete capability flags so the existing dataflow/taint guards
    # in callers can short-circuit on subsequent invocations rather than
    # re-running the same broken Joern script.  See container_joern_client
    # ``_normalize_joern_failure`` for the same logic.
    if op_name == "ensure_indexed" or phase_name in ("parse", "cpg_load"):
        failure["joern_structural_ok"] = False
        failure["joern_dataflow_ok"] = False
        failure["joern_load_mode"] = ""
    elif overlay_failure and phase_name == "query":
        failure["joern_structural_ok"] = True
        failure["joern_dataflow_ok"] = False
        failure["joern_load_mode"] = "structural_only"
    return failure


def _missing_payload_failure(output: str, *, op_name: str) -> dict[str, Any]:
    excerpt = _build_joern_output_excerpt(output)
    detail = "\n".join(excerpt) if excerpt else "missing_json_payload"
    failure = _normalize_joern_failure(detail, op_name=op_name, phase="query")
    failure["error"] = "missing_json_payload"
    failure["error_kind"] = "missing_payload"
    failure["error_excerpt"] = excerpt
    return failure


def _looks_like_overlay_failure(detail: str) -> bool:
    return any(marker in detail for marker in _OVERLAY_FAILURE_MARKERS)


def _summarize_joern_error(detail: str) -> str:
    for line in detail.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{") and stripped.endswith("}"):
            continue
        return stripped[:240]
    return "joern command failed"


def _build_joern_output_excerpt(detail: str, *, max_lines: int = 3) -> list[str]:
    excerpt: list[str] = []
    for raw_line in detail.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped in {_JSON_START, _JSON_END}:
            continue
        excerpt.append(stripped[:240])
        if len(excerpt) >= max_lines:
            break
    return excerpt


def _joern_query_template(*, cpg_var: str, query_body: str, enhance: bool = True) -> str:
    cpg_alias = "" if cpg_var == "cpg" else f"val {cpg_var} = cpg\n"
    import_line = 'importCpg("__CPG_PATH__")' if enhance else 'importCpg("__CPG_PATH__", "cpg", false)'
    return f"""{import_line}
import io.shiftleft.semanticcpg.language.*
def _lineInt(line: Option[Integer]): Int = line.map(_.intValue).getOrElse(-1)
{cpg_alias}\
{query_body}
"""
