"""Joern client that executes inside the benchmark container via docker exec."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("security.container_joern_client")

_JSON_START = "__MSWEA_JOERN_JSON_START__"
_JSON_END = "__MSWEA_JOERN_JSON_END__"
_STALE_RUNTIME_ERROR = "joern runtime layout is stale; rebuild the Joern runtime image"
_INCOMPLETE_JAVA_ERROR = "joern runtime java-home is incomplete; refresh the Joern runtime volume"
_OVERLAY_FAILURE_MARKERS = (
    "ReachingDefPass failed",
    "Applying default overlays",
    "OssDataFlow.create",
)
_JOERN_LANGUAGE_EXTENSION_WEIGHTS: dict[str, dict[str, int]] = {
    "c": {
        ".c": 4,
        ".cc": 4,
        ".cpp": 4,
        ".cxx": 4,
        ".h": 1,
        ".hh": 1,
        ".hpp": 1,
    },
    "jssrc": {
        ".js": 1,
        ".jsx": 1,
        ".ts": 1,
        ".tsx": 1,
    },
    "rubysrc": {
        ".rb": 2,
    },
    "pythonsrc": {
        ".py": 2,
    },
    "php": {
        ".php": 2,
    },
    "javasrc": {
        ".java": 2,
    },
    "csharpsrc": {
        ".cs": 2,
    },
    "golang": {
        ".go": 2,
    },
}
_JOERN_LANGUAGE_PRIORITY = (
    "rubysrc",
    "c",
    "jssrc",
    "pythonsrc",
    "php",
    "javasrc",
    "csharpsrc",
    "golang",
)
_JOERN_LANGUAGE_SCORE_MARGIN = 1.5
_JOERN_LANGUAGE_MIN_SCORE = 3
_DATAFLOW_OPERATIONS = {"dataflow_slice", "trace_taint_flow"}


class DockerExecJoernClient:
    """Run Joern bootstrap and queries inside the active docker environment."""

    def __init__(
        self,
        project_root: Path,
        *,
        execution_env: Any,
        joern_language: str = "",
        container_runtime_path: str = "/opt/joern",
        container_cache_path: str = "/opt/joern-cache",
        bootstrap_timeout: int = 900,
        query_timeout: int = 180,
    ) -> None:
        self.project_root = project_root
        self.execution_env = execution_env
        self.container_project_root = getattr(getattr(execution_env, "config", None), "cwd", str(project_root))
        self.joern_language = joern_language
        self.container_runtime_path = container_runtime_path
        self.container_cache_path = container_cache_path
        self.bootstrap_timeout = bootstrap_timeout
        self.query_timeout = query_timeout
        self._bootstrap_status: dict[str, Any] | None = None
        self._index_status: dict[str, Any] | None = None
        self._terminal_failure: dict[str, Any] | None = None

    async def ensure_indexed(self, project_root: Path, *, force: bool = False) -> dict[str, Any]:
        await self._ensure_bootstrap()
        if self._terminal_failure is not None and not force:
            return self._cached_failure("ensure_indexed")
        result = self._invoke(
            self._ensure_index_script(force=force),
            timeout=max(self.query_timeout, 300),
            op_name="ensure_indexed",
        )
        self._index_status = dict(result)
        return result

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
        await self._ensure_bootstrap()
        if self._terminal_failure is not None:
            return self._cached_failure("dataflow_slice")
        if self._index_status and self._index_status.get("joern_dataflow_ok") is False:
            return self._capability_blocked_payload("dataflow_slice", "dataflow_unavailable")
        return self._invoke(
            self._query_script(
                f"""
val resultLimit = {max(depth, 1) * 5}
val results =
  if ("{_esc(symbol)}".nonEmpty) {{
    ujson.Arr.from(cpg.identifier.name("{_esc(symbol)}").take(resultLimit).map(n => ujson.Obj(
      "code" -> ujson.Str(Option(n.code).getOrElse("")),
      "line" -> ujson.Num(_lineDouble(n.lineNumber)),
      "label" -> ujson.Str("identifier")
    )))
  }} else {{
    ujson.Arr.from(cpg.file.name(".*{_esc(file_path)}").ast.isCall.lineNumberGte({line_start or 1}).lineNumberLte({line_end or line_start or 1}).take(resultLimit).map(n => ujson.Obj(
      "code" -> ujson.Str(Option(n.code).getOrElse("")),
      "line" -> ujson.Num(_lineDouble(n.lineNumber)),
      "label" -> ujson.Str("call")
    )))
  }}
val payload = ujson.Obj(
  "backend" -> ujson.Str("joern"),
  "direction" -> ujson.Str("{_esc(direction)}"),
  "results" -> results
)
println(ujson.write(payload, 0))
"""
            ),
            timeout=self.query_timeout,
            op_name="dataflow_slice",
        )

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
        await self._ensure_bootstrap()
        if self._terminal_failure is not None:
            return self._cached_failure("trace_taint_flow")
        if self._index_status and self._index_status.get("joern_dataflow_ok") is False:
            return self._capability_blocked_payload("trace_taint_flow", "dataflow_unavailable")
        return self._invoke(
            self._query_script(
                f"""
val sources = if ("{_esc(source_symbol)}".nonEmpty) cpg.identifier.name("{_esc(source_symbol)}").l else cpg.call.lineNumberGte({line_start or 1}).lineNumberLte({line_end or line_start or 1}).l
val sinks = if ("{_esc(sink_symbol)}".nonEmpty) cpg.call.name(".*{_esc(sink_symbol)}.*").l else cpg.call.name(".*").l
val paths = ujson.Arr.from(sources.take({max(depth, 1)}).flatMap(src => sinks.take({max(depth, 1)}).map(sink => ujson.Obj(
  "source" -> ujson.Str(Option(src.code).getOrElse("")),
  "sink" -> ujson.Str(Option(sink.code).getOrElse("")),
  "source_line" -> ujson.Num(_lineDouble(src.lineNumber)),
  "sink_line" -> ujson.Num(_lineDouble(sink.lineNumber))
))))
val payload = ujson.Obj(
  "backend" -> ujson.Str("joern"),
  "paths" -> paths
)
println(ujson.write(payload, 0))
"""
            ),
            timeout=self.query_timeout,
            op_name="trace_taint_flow",
        )

    async def find_reachable_sinks(
        self,
        *,
        symbol: str = "",
        file_path: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        await self._ensure_bootstrap()
        if self._terminal_failure is not None:
            return self._cached_failure("find_reachable_sinks")
        return self._invoke(
            self._query_script(
                f"""
val sinks = ujson.Arr.from(cpg.call.name(".*(exec|system|query|write|send|open|eval).*").take({max(limit, 1)}).map(n => ujson.Obj(
  "code" -> ujson.Str(Option(n.code).getOrElse("")),
  "line" -> ujson.Num(_lineDouble(n.lineNumber)),
  "file" -> ujson.Str(n.file.name.headOption.getOrElse(""))
)).l)
val payload = ujson.Obj(
  "backend" -> ujson.Str("joern"),
  "results" -> sinks,
  "symbol" -> ujson.Str("{_esc(symbol)}"),
  "file_path" -> ujson.Str("{_esc(file_path)}")
)
println(ujson.write(payload, 0))
"""
            ),
            timeout=self.query_timeout,
            op_name="find_reachable_sinks",
        )

    async def find_control_dependencies(
        self,
        *,
        file_path: str,
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        await self._ensure_bootstrap()
        if self._terminal_failure is not None:
            return self._cached_failure("find_control_dependencies")
        return self._invoke(
            self._query_script(
                f"""
val controls = cpg.controlStructure
  .where(_.file.name(".*{_esc(file_path)}"))
  .lineNumberGte({line_start or 1})
  .lineNumberLte({max(line_end or line_start or 1, line_start or 1) + 25})
  .filter(n => "{_esc(symbol)}".isEmpty || Option(n.code).getOrElse("").matches(".*{_esc(symbol)}.*"))
  .take({max(limit, 1)})
  .map(n => ujson.Obj(
    "code" -> ujson.Str(Option(n.code).getOrElse("")),
    "line" -> ujson.Num(_lineDouble(n.lineNumber)),
    "type" -> ujson.Str(Option(n.controlStructureType).getOrElse(""))
  ))
  .l
val payload = ujson.Obj(
  "backend" -> ujson.Str("joern"),
  "results" -> ujson.Arr.from(controls)
)
println(ujson.write(payload, 0))
"""
            ),
            timeout=self.query_timeout,
            op_name="find_control_dependencies",
        )

    async def find_error_paths(
        self,
        *,
        file_path: str = "",
        symbol: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        await self._ensure_bootstrap()
        if self._terminal_failure is not None:
            return self._cached_failure("find_error_paths")
        return self._invoke(
            self._query_script(
                f"""
val errors = ujson.Arr.from(cpg.call.code(".*(throw|panic|abort|return .*ERROR|goto fail|raise).*").take({max(limit, 1)}).map(n => ujson.Obj(
  "code" -> ujson.Str(Option(n.code).getOrElse("")),
  "line" -> ujson.Num(_lineDouble(n.lineNumber)),
  "file" -> ujson.Str(n.file.name.headOption.getOrElse(""))
)).l)
val payload = ujson.Obj(
  "backend" -> ujson.Str("joern"),
  "results" -> errors,
  "symbol" -> ujson.Str("{_esc(symbol)}"),
  "file_path" -> ujson.Str("{_esc(file_path)}")
)
println(ujson.write(payload, 0))
"""
            ),
            timeout=self.query_timeout,
            op_name="find_error_paths",
        )

    async def _ensure_bootstrap(self) -> None:
        if self._bootstrap_status is not None:
            result = self._bootstrap_status
        else:
            result = self._invoke(self._bootstrap_script(), timeout=self.bootstrap_timeout)
            self._bootstrap_status = result
        if not result.get("ok"):
            raise RuntimeError(result.get("error", "joern bootstrap failed"))

    def _invoke(self, script: str, *, timeout: int, op_name: str = "command") -> dict[str, Any]:
        output = self.execution_env.execute_internal(script, cwd=self.container_project_root, timeout=timeout)
        raw_output = output.get("output") or output.get("exception_info") or ""
        phase = "query" if op_name != "ensure_indexed" else "parse"
        if output.get("returncode") != 0:
            payload = _extract_json_payload(raw_output)
            failure = _normalize_joern_failure(raw_output, payload=payload, op_name=op_name, phase=phase)
            if _is_terminal_joern_failure(failure):
                self._terminal_failure = dict(failure)
            self._absorb_index_capability(failure)
            details = failure.get("error_excerpt") or []
            if details:
                logger.warning(
                    "Container Joern %s failed (%s): %s\n  %s",
                    op_name,
                    failure["status"],
                    failure["error"],
                    "\n  ".join(details),
                )
            else:
                logger.warning("Container Joern %s failed (%s): %s", op_name, failure["status"], failure["error"])
            return failure
        payload = _extract_json_payload(raw_output)
        if payload is None:
            failure = _normalize_joern_failure("missing_json_payload", op_name=op_name, phase=phase)
            failure["error"] = "missing_json_payload"
            failure["error_kind"] = "missing_payload"
            failure["error_excerpt"] = _build_joern_error_excerpt(raw_output, max_lines=3)
            if _is_terminal_joern_failure(failure):
                self._terminal_failure = dict(failure)
            self._absorb_index_capability(failure)
            logger.warning(
                "Container Joern %s returned success without JSON payload: %s",
                op_name,
                " | ".join(failure.get("error_excerpt") or [failure["error"]]),
            )
            return failure
        payload.setdefault("backend", "joern")
        payload.setdefault("results", [])
        payload.setdefault("paths", [])
        payload.setdefault("status", "ready")
        payload["found"] = bool(payload.get("results") or payload.get("paths"))
        payload.setdefault("fallback_used", False)
        payload.setdefault("ok", payload["found"] or payload["status"] == "ready")
        payload.setdefault("operation", op_name)
        payload.setdefault("phase", "queryable" if payload.get("ok") else phase)
        payload.setdefault("detail", str(payload.get("stats_error") or payload.get("raw_error") or "").strip()[:240])
        payload.setdefault("requested_language", self.joern_language)
        payload.setdefault("joern_structural_ok", bool(payload.get("ok", False)))
        payload.setdefault("joern_dataflow_ok", bool(payload.get("ok", False)))
        payload.setdefault("joern_load_mode", "full" if payload.get("ok", False) else "")
        if payload.get("stats_ok") is False and str(payload.get("status", "")).strip() == "ready":
            payload["status"] = "degraded"
            payload["ok"] = False
            payload["health_ok"] = False
            payload["health_phase"] = "cpg_load"
            payload.setdefault("phase", "cpg_load")
            payload["error_kind"] = "cpg_load_failure"
            if not str(payload.get("error", "")).strip():
                payload["error"] = "joern indexed CPG is not queryable"
            if _is_terminal_joern_failure(payload):
                self._terminal_failure = dict(payload)
        if payload.get("empty_graph") and str(payload.get("status", "")).strip() == "ready":
            payload["status"] = "degraded"
            payload["ok"] = False
            payload["health_ok"] = False
            payload["health_phase"] = "empty_graph"
            payload["phase"] = "empty_graph"
            payload["error_kind"] = "empty_graph"
            payload["fallback_used"] = True
            if not str(payload.get("error", "")).strip():
                payload["error"] = "joern indexed CPG is structurally empty; likely wrong frontend selection"
            payload["detail"] = _summarize_empty_graph_detail(
                requested_language=str(payload.get("requested_language", "") or self.joern_language),
                detected_language=str(payload.get("language", "") or ""),
            )
        return payload

    def _cached_failure(self, op_name: str) -> dict[str, Any]:
        payload = dict(self._terminal_failure or {})
        payload.setdefault("backend", "joern")
        payload.setdefault("results", [])
        payload.setdefault("paths", [])
        payload["ok"] = False
        payload["fallback_used"] = True
        payload["operation"] = op_name
        return payload

    def _capability_blocked_payload(self, op_name: str, error_kind: str) -> dict[str, Any]:
        return {
            "backend": "joern",
            "found": False,
            "results": [],
            "paths": [],
            "ok": False,
            "status": "unavailable",
            "error": "joern dataflow overlays are unavailable; structural-only Joern mode is active",
            "error_kind": error_kind,
            "fallback_used": True,
            "operation": op_name,
            "phase": "query",
            "joern_structural_ok": True,
            "joern_dataflow_ok": False,
            "joern_load_mode": "structural_only",
        }

    def _absorb_index_capability(self, failure: dict[str, Any]) -> None:
        """Self-heal ``_index_status`` from query-time overlay failures.

        ``ensure_indexed`` populates ``self._index_status`` with capability
        flags, but a CPG that parsed cleanly can still hit overlay failures
        the first time a dataflow query lazy-loads them.  Without this, every
        subsequent ``dataflow_slice``/``trace_taint_flow`` call would re-spawn
        Joern only to replay the same Java traceback.  We mirror the verdict
        from the failure dict so the existing capability guard short-circuits.
        """
        if failure.get("error_kind") != "overlay_failure":
            return
        if "joern_dataflow_ok" not in failure:
            return
        if self._index_status is None:
            self._index_status = {}
        # Once a query proves dataflow is unavailable, that verdict is sticky
        # for the rest of the client's life.  We always demote ``joern_load_
        # mode`` to ``structural_only`` so it matches the capability flag and
        # ``_query_script`` switches to ``enhance=false`` if anything ever
        # tries Joern again.
        self._index_status["joern_dataflow_ok"] = bool(failure.get("joern_dataflow_ok", False))
        if "joern_structural_ok" in failure:
            existing = self._index_status.get("joern_structural_ok")
            if not existing:
                self._index_status["joern_structural_ok"] = bool(failure.get("joern_structural_ok"))
        load_mode = failure.get("joern_load_mode") or "structural_only"
        self._index_status["joern_load_mode"] = str(load_mode)

    def _bootstrap_script(self) -> str:
        return f"""python3 - <<'PY'
import json
import pathlib
import shutil
import os

JSON_START = "{_JSON_START}"
JSON_END = "{_JSON_END}"
runtime_path = pathlib.Path("{self.container_runtime_path}")

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

def detect_bin(name: str):
    candidates = [
        runtime_path / name,
        runtime_path / "bin" / name,
        runtime_path / "joern-home" / "bin" / name,
        runtime_path / "joern-cli" / name,
        runtime_path / "joern-home" / "joern-cli" / name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which(name) or ""

def detect_java():
    candidates = [
        runtime_path / "java-home" / "bin" / "java",
        runtime_path / "jre" / "bin" / "java",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which("java") or ""

legacy_layout = (runtime_path / "joern-cli").exists() or (runtime_path / "joern-home" / "joern-cli").exists()
packaged_layout = (runtime_path / "bin").exists() and (runtime_path / "java-home").exists()
if legacy_layout and not packaged_layout:
    emit({{"ok": False, "status": "unavailable", "error": "{_STALE_RUNTIME_ERROR}"}})
    raise SystemExit(1)

required_java_assets = [
    runtime_path / "java-home" / "lib" / "tzdb.dat",
    runtime_path / "java-home" / "conf" / "security" / "java.security",
]
if packaged_layout and any(not asset.exists() for asset in required_java_assets):
    emit({{"ok": False, "status": "unavailable", "error": "{_INCOMPLETE_JAVA_ERROR}"}})
    raise SystemExit(1)

joern_bin = detect_bin("joern")
joern_parse_bin = detect_bin("joern-parse")
java_bin = detect_java()
if not joern_bin or not joern_parse_bin or not java_bin:
    emit({{"ok": False, "status": "unavailable", "error": "joern runtime missing java or cli"}})
    raise SystemExit(1)

pathlib.Path("{self.container_cache_path}").mkdir(parents=True, exist_ok=True)
emit({{"ok": True, "status": "ready", "joern_bin": joern_bin, "joern_parse_bin": joern_parse_bin, "java_bin": java_bin}})
PY"""

    def _ensure_index_script(self, *, force: bool) -> str:
        cache_key = hashlib.sha256(str(self.container_project_root).encode("utf-8")).hexdigest()[:16]
        requested_language = self.joern_language
        return f"""python3 - <<'PY'
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile

JSON_START = "{_JSON_START}"
JSON_END = "{_JSON_END}"
runtime_path = pathlib.Path("{self.container_runtime_path}")
cache_root = pathlib.Path("{self.container_cache_path}")
project_root = pathlib.Path("{self.container_project_root}")
cache_key = "{cache_key}"
requested_language = {_json_dumps(requested_language)}

def emit(payload):
    print(JSON_START)
    print(json.dumps(payload))
    print(JSON_END)

def detect_language(root: pathlib.Path):
    extension_scores = {{language: 0 for language in {_json_dumps(list(_JOERN_LANGUAGE_EXTENSION_WEIGHTS.keys()))}}}
    language_file_counts = {{language: 0 for language in {_json_dumps(list(_JOERN_LANGUAGE_EXTENSION_WEIGHTS.keys()))}}}
    weights = {_json_dumps(_JOERN_LANGUAGE_EXTENSION_WEIGHTS)}
    priority = {_json_dumps(list(_JOERN_LANGUAGE_PRIORITY))}
    supported = {{ext for ext_map in weights.values() for ext in ext_map}}
    excluded_dirs = {{".mini-swe-agent", ".mcp-vector-search"}}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in excluded_dirs for part in relative.parts):
            continue
        if any(part.startswith(".") for part in relative.parts):
            continue
        suffix = path.suffix.lower()
        if suffix not in supported:
            continue
        for language, extension_weights in weights.items():
            weight = extension_weights.get(suffix)
            if weight:
                extension_scores[language] += int(weight)
                language_file_counts[language] += 1
    ranked = sorted(
        extension_scores.items(),
        key=lambda item: (
            item[1],
            language_file_counts[item[0]],
            -priority.index(item[0]),
        ),
        reverse=True,
    )
    if not ranked or ranked[0][1] < {_JOERN_LANGUAGE_MIN_SCORE}:
        return "", "insufficient_supported_files"
    best_language, best_score = ranked[0]
    second_score = ranked[1][1] if len(ranked) > 1 else 0
    if language_scores_are_ambiguous(extension_scores, language_file_counts, best_language, {_JOERN_LANGUAGE_SCORE_MARGIN}):
        return "", "ambiguous_language_mix"
    return best_language, f"{{best_language}}_score={{best_score}};next_best={{second_score}}"

def language_scores_are_ambiguous(extension_scores, language_file_counts, best_language, margin):
    best_score = int(extension_scores.get(best_language, 0) or 0)
    sorted_scores = sorted(extension_scores.values(), reverse=True)
    second_score = sorted_scores[1] if len(sorted_scores) > 1 else 0
    if second_score and best_score < int(second_score * margin):
        return True
    if best_language == "c":
        ruby_score = int(extension_scores.get("rubysrc", 0) or 0)
        ruby_files = int(language_file_counts.get("rubysrc", 0) or 0)
        c_files = int(language_file_counts.get("c", 0) or 0)
        if ruby_score and ruby_files and c_files and ruby_score * 2 >= best_score:
            return True
    return False

def expected_cache_meta(root_path: pathlib.Path, requested_language_value: str):
    return {{
        "cache_version": 1,
        "project_root": str(root_path),
        "requested_language": requested_language_value,
    }}

def extract_json_payload(output: str):
    if "{_JSON_START}" in output and "{_JSON_END}" in output:
        candidate = output.split("{_JSON_START}", 1)[1].split("{_JSON_END}", 1)[0].strip()
        if candidate:
            try:
                return json.loads(candidate)
            except Exception:
                pass
    stripped = output.strip()
    if stripped.startswith("{{") and stripped.endswith("}}"):
        try:
            return json.loads(stripped)
        except Exception:
            pass
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("{{") and line.endswith("}}"):
            try:
                return json.loads(line)
            except Exception:
                continue
    first = output.find("{{")
    last = output.rfind("}}")
    if first != -1 and last != -1 and last > first:
        candidate = output[first:last + 1].strip()
        try:
            return json.loads(candidate)
        except Exception:
            return None
    return None

def detect_bin(name: str):
    candidates = [
        runtime_path / name,
        runtime_path / "bin" / name,
        runtime_path / "joern-home" / "bin" / name,
        runtime_path / "joern-cli" / name,
        runtime_path / "joern-home" / "joern-cli" / name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which(name) or ""

def detect_java():
    candidates = [
        runtime_path / "java-home" / "bin" / "java",
        runtime_path / "jre" / "bin" / "java",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which("java") or ""

joern_parse_bin = detect_bin("joern-parse")
joern_bin = detect_bin("joern")
java_bin = detect_java()
if not joern_parse_bin or not joern_bin or not java_bin:
    emit({{"ok": False, "status": "unavailable", "error": "joern runtime missing java or joern-parse"}})
    raise SystemExit(1)

env = dict(os.environ)
java_home = str(pathlib.Path(java_bin).parent.parent)
env["JAVA_HOME"] = java_home
env["PATH"] = f"{{pathlib.Path(java_bin).parent}}{{os.pathsep}}" + env.get("PATH", "")

project_cache = cache_root / cache_key
project_cache.mkdir(parents=True, exist_ok=True)
cpg_path = project_cache / "cpg.bin"
metadata_path = project_cache / "cpg.meta.json"
failed_sentinel_path = project_cache / "cpg.failed.json"
language_reason = ""
if not requested_language:
    requested_language, language_reason = detect_language(project_root)
expected_meta = expected_cache_meta(project_root, requested_language)
cached_meta = None
if metadata_path.exists():
    try:
        cached_meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    except Exception:
        cached_meta = None
cache_matches = cpg_path.exists() and cached_meta == expected_meta
# Persistent failure sentinel: when a previous run on this exact cache key /
# language hit a non-recoverable Joern error (e.g. mruby's RUBYSRC frontend
# failing the ReachingDef pass), short-circuit subsequent ensure_indexed
# calls so we do not pay the joern-parse + JVM warmup cost only to replay
# the same Java traceback for every retrieval / trace iteration.  The
# sentinel is keyed by ``(project_root, requested_language)`` and ignored on
# explicit ``force=True``.
if not {str(force)} and failed_sentinel_path.exists():
    try:
        cached_failure = json.loads(failed_sentinel_path.read_text(encoding="utf-8"))
    except Exception:
        cached_failure = None
    if isinstance(cached_failure, dict) and cached_failure.get("requested_language") == requested_language:
        cached_failure.setdefault("ok", False)
        cached_failure.setdefault("status", "degraded")
        cached_failure.setdefault("backend", "joern")
        cached_failure.setdefault("error_kind", "overlay_failure")
        cached_failure.setdefault("phase", "parse")
        cached_failure.setdefault("operation", "ensure_indexed")
        cached_failure.setdefault("fallback_used", True)
        cached_failure["cached_failure"] = True
        cached_failure["cpg_path"] = str(cpg_path)
        cached_failure["cache_key"] = cache_key
        emit(cached_failure)
        raise SystemExit(0)
should_rebuild = {str(force)} or not cpg_path.exists() or not cache_matches
was_cached = cpg_path.exists() and not should_rebuild
if should_rebuild:
    if cpg_path.exists():
        cpg_path.unlink()
    if metadata_path.exists():
        metadata_path.unlink()
    parse_command = [joern_parse_bin, str(project_root)]
    if requested_language:
        parse_command.extend(["--language", requested_language])
    parse_command.extend(["--output", str(cpg_path)])
    result = subprocess.run(
        parse_command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
        env=env,
    )
    if result.returncode != 0:
        # Record the failure verdict on disk so subsequent ensure_indexed
        # invocations short-circuit (see sentinel check above).  We persist
        # only when overlay markers are present — transient failures should
        # be retried on the next run.
        raw_parse_error = (result.stdout or "").strip()
        is_overlay = (
            "Applying default overlays" in raw_parse_error
            or "ReachingDefPass failed" in raw_parse_error
            or "OssDataFlow" in raw_parse_error
        )
        if is_overlay:
            try:
                failed_sentinel_path.write_text(
                    json.dumps({{
                        "requested_language": requested_language,
                        "error": "joern default overlays failed during CPG creation; cached failure verdict",
                        "error_kind": "overlay_failure",
                        "phase": "parse",
                        "joern_structural_ok": False,
                        "joern_dataflow_ok": False,
                        "joern_load_mode": "",
                        "raw_error_excerpt": raw_parse_error.splitlines()[-12:],
                    }}),
                    encoding="utf-8",
                )
            except Exception:
                pass
        emit({{"ok": False, "status": "error", "error": raw_parse_error}})
        raise SystemExit(1)
    metadata_path.write_text(json.dumps(expected_meta), encoding="utf-8")
    # Successful re-parse invalidates any prior failure verdict.
    if failed_sentinel_path.exists():
        try:
            failed_sentinel_path.unlink()
        except Exception:
            pass

def build_stats_script(load_mode: str):
    if load_mode == "structural_only":
        return '''
println("{_JSON_START}")
importCpg("{self.container_cache_path}/{cache_key}/cpg.bin", "cpg-structural", false)
import io.shiftleft.semanticcpg.language.*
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
println("{_JSON_END}")
'''
    return '''
import io.shiftleft.semanticcpg.language.*

println("{_JSON_START}")
importCpg("{self.container_cache_path}/{cache_key}/cpg.bin")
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
println("{_JSON_END}")
'''
def run_stats_script(load_mode: str):
    stats_script = build_stats_script(load_mode)
    with tempfile.NamedTemporaryFile("w", suffix=".sc", delete=False, encoding="utf-8") as handle:
        handle.write(stats_script)
        stats_script_path = handle.name
    return subprocess.run(
        [joern_bin, "--script", stats_script_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
        env=env,
    )
stats_result = run_stats_script("full")
stats_ok = stats_result.returncode == 0
stats_payload = {{}}
if stats_ok:
    stats_payload = extract_json_payload(stats_result.stdout or "") or {{}}
    if not stats_payload:
        stats_ok = False
stats_load_mode = "full"
stats_error = "" if stats_ok else (stats_result.stdout or "").strip()
joern_structural_ok = stats_ok
joern_dataflow_ok = stats_ok
if not stats_ok and ("Applying default overlays" in stats_error or "ReachingDefPass failed" in stats_error or "OssDataFlow.create" in stats_error):
    fallback_result = run_stats_script("structural_only")
    fallback_payload = extract_json_payload(fallback_result.stdout or "") or {{}}
    if fallback_result.returncode == 0 and fallback_payload:
        stats_result = fallback_result
        stats_payload = fallback_payload
        stats_ok = True
        stats_load_mode = "structural_only"
        joern_structural_ok = True
        joern_dataflow_ok = False
    else:
        stats_error = (fallback_result.stdout or "").strip() or stats_error

health_ok = stats_ok
empty_graph = (
    stats_ok
    and int(stats_payload.get("file_count", 0) or 0) == 0
    and int(stats_payload.get("method_count", 0) or 0) == 0
    and int(stats_payload.get("call_count", 0) or 0) == 0
)
if empty_graph:
    health_ok = False
health_phase = "empty_graph" if empty_graph else ("queryable" if stats_ok else "cpg_load")
status = "ready" if health_ok else "degraded"
error = ""
error_kind = ""
detail = ""
if empty_graph:
    error = "joern indexed CPG is structurally empty; likely wrong frontend selection"
    error_kind = "empty_graph"
    detail = "{_esc(_summarize_empty_graph_detail(requested_language=requested_language, detected_language='__DETECTED_LANGUAGE__'))}".replace("__DETECTED_LANGUAGE__", str(stats_payload.get("language", "") or ""))
elif not health_ok:
    error = "joern indexed CPG is not queryable"
    error_kind = "cpg_load_failure"
elif stats_load_mode == "structural_only":
    status = "degraded"
    error = "joern default overlays failed; continuing with structural-only queries"
    error_kind = "overlay_failure"
    detail = "default overlays/dataflow unavailable; structural Joern queries remain enabled"

emit({{
    "ok": health_ok or stats_load_mode == "structural_only",
    "status": status,
    "cpg_path": str(cpg_path),
    "cache_key": cache_key,
    "cached": was_cached,
    "health_ok": health_ok,
    "health_phase": health_phase,
    "error": error,
    "error_kind": error_kind,
    "detail": detail,
    "stats_ok": stats_ok,
    "stats_error": stats_error,
    "file_count": int(stats_payload.get("file_count", 0) or 0),
    "method_count": int(stats_payload.get("method_count", 0) or 0),
    "call_count": int(stats_payload.get("call_count", 0) or 0),
    "language": str(stats_payload.get("language", "") or ""),
    "root": str(stats_payload.get("root", "") or ""),
    "hash": str(stats_payload.get("hash", "") or ""),
    "empty_graph": empty_graph,
    "requested_language": requested_language,
    "language_reason": language_reason,
    "joern_structural_ok": joern_structural_ok,
    "joern_dataflow_ok": joern_dataflow_ok,
    "joern_load_mode": stats_load_mode,
}})
PY"""

    def _query_script(self, query_body: str) -> str:
        cache_key = hashlib.sha256(str(self.container_project_root).encode("utf-8")).hexdigest()[:16]
        cpg_path = f"{self.container_cache_path}/{cache_key}/cpg.bin"
        enhance_literal = "false" if self._index_status and self._index_status.get("joern_load_mode") == "structural_only" else "true"
        scala_body = f"""importCpg("{_esc(cpg_path)}", "cpg-query", {enhance_literal})
import io.shiftleft.semanticcpg.language.*

def _lineDouble(line: Any): Double = line match {{
  case null => -1.0
  case None => -1.0
  case Some(value) => _lineDouble(value)
  case value: java.lang.Number => value.doubleValue
  case value: scala.Int => value.toDouble
  case value: scala.Long => value.toDouble
  case value: String => scala.util.Try(value.toDouble).getOrElse(-1.0)
  case _ => -1.0
}}

try {{
{_indent_scala_block(query_body.strip(), spaces=2)}
}} catch {{
  case e: Throwable =>
    val errorMessage = Option(e.getMessage).getOrElse("")
    val payload = ujson.Obj(
      "ok" -> ujson.False,
      "backend" -> ujson.Str("joern"),
      "status" -> ujson.Str("error"),
      "error" -> ujson.Str(e.getClass.getName + ": " + errorMessage),
      "error_kind" -> ujson.Str("query_failure"),
      "fallback_used" -> ujson.False,
      "results" -> ujson.Arr(),
      "paths" -> ujson.Arr()
    )
    println("{_JSON_START}")
    println(ujson.write(payload, 0))
    println("{_JSON_END}")
}}
"""
        script_literal = json.dumps(scala_body)
        return f"""python3 - <<'PY'
import json
import os
import pathlib
import shutil
import subprocess
import tempfile

runtime_path = pathlib.Path("{self.container_runtime_path}")

def detect_bin(name: str):
    candidates = [
        runtime_path / name,
        runtime_path / "bin" / name,
        runtime_path / "joern-home" / "bin" / name,
        runtime_path / "joern-cli" / name,
        runtime_path / "joern-home" / "joern-cli" / name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which(name) or ""

def detect_java():
    candidates = [
        runtime_path / "java-home" / "bin" / "java",
        runtime_path / "jre" / "bin" / "java",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which("java") or ""

joern_bin = detect_bin("joern")
java_bin = detect_java()
if not joern_bin or not java_bin:
    print("{_JSON_START}")
    print(json.dumps({{"ok": False, "backend": "joern", "error": "joern runtime missing java or cli", "results": [], "paths": []}}))
    print("{_JSON_END}")
    raise SystemExit(0)

env = dict(os.environ)
java_home = str(pathlib.Path(java_bin).parent.parent)
env["JAVA_HOME"] = java_home
env["PATH"] = f"{{pathlib.Path(java_bin).parent}}{{os.pathsep}}" + env.get("PATH", "")

script_content = {script_literal}
with tempfile.NamedTemporaryFile("w", suffix=".sc", delete=False, encoding="utf-8") as handle:
    handle.write(script_content)
    script_path = handle.name
result = subprocess.run(
    [joern_bin, "--script", script_path],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
    check=False,
    env=env,
)
print(result.stdout)
raise SystemExit(result.returncode)
PY"""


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


def _json_dumps(value: Any) -> str:
    return json.dumps(value)


def _summarize_empty_graph_detail(*, requested_language: str = "", detected_language: str = "") -> str:
    detail = "indexed CPG returned zero files, methods, and calls"
    if requested_language or detected_language:
        detail += f" (requested={requested_language or 'auto'}, detected={detected_language or 'unknown'})"
    return detail


def _normalize_joern_failure(
    output: str,
    *,
    payload: dict[str, Any] | None = None,
    op_name: str = "command",
    phase: str = "",
) -> dict[str, Any]:
    payload = payload or {}
    raw_error = str(payload.get("error") or output or "").strip()
    status = str(payload.get("status") or "error")
    phase_name = phase or ("query" if op_name != "ensure_indexed" else "parse")
    error_kind = "query_failure" if phase_name == "query" else "parse_failure"
    fallback_used = False
    error = ""

    overlay_failure = _looks_like_overlay_failure(raw_error)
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
        error = _summarize_joern_error(raw_error) if raw_error else "joern cpg_load failed"
    elif raw_error:
        error = _summarize_joern_error(raw_error)
    else:
        error = "joern command failed"
    # Bump the visible excerpt for overlay failures so the actual Joern
    # exception class (e.g. ``NoSuchElementException: key not found:
    # MethodParameterOut``) is included alongside ``Applying default
    # overlays``/``ReachingDefPass failed`` markers — the first 3 lines were
    # often just generic ForkJoinTask noise.
    excerpt_lines = 10 if overlay_failure else 3
    error_excerpt = _build_joern_error_excerpt(raw_error, max_lines=excerpt_lines)
    overlay_diagnostic = _format_overlay_diagnostic(raw_error) if overlay_failure else ""

    failure = {
        "ok": False,
        "backend": "joern",
        "found": False,
        "results": [],
        "paths": [],
        "status": status,
        "error": error,
        "error_kind": error_kind,
        "fallback_used": fallback_used,
        "raw_error": raw_error,
        "operation": op_name,
        "phase": phase_name,
        "detail": raw_error[:240],
        "error_excerpt": error_excerpt,
    }
    if overlay_diagnostic:
        failure["overlay_diagnostic"] = overlay_diagnostic
    # Surface concrete capability flags so downstream short-circuits work even
    # when ensure_indexed crashes before emitting its full stats payload.  Two
    # cases matter:
    #   1) ensure_indexed failure (parse/cpg_load): we have NO usable index.
    #      Mark structural=False, dataflow=False so subsequent queries don't
    #      try to revive the same broken CPG.
    #   2) Query-time overlay failure: the CPG itself parsed (we got to a
    #      query) but its dataflow overlays cannot be applied.  Mark
    #      structural=True, dataflow=False so the capability guard in
    #      ``dataflow_slice``/``trace_taint_flow``/etc. immediately blocks
    #      future overlay-dependent queries on this client instance.
    if op_name == "ensure_indexed" or phase_name in ("parse", "cpg_load"):
        failure["joern_structural_ok"] = False
        failure["joern_dataflow_ok"] = False
        failure["joern_load_mode"] = ""
    elif overlay_failure and phase_name == "query":
        failure["joern_structural_ok"] = True
        failure["joern_dataflow_ok"] = False
        failure["joern_load_mode"] = "structural_only"
    return failure


def _format_overlay_diagnostic(raw_error: str, *, max_chars: int = 2000) -> str:
    """Distil ``raw_error`` to the most informative excerpt for an overlay
    failure: the Joern frontend banner, the failing pass name and the JVM
    exception class with its top stack frame.  Truncated to ``max_chars`` so
    we don't blow the prompt budget."""
    if not raw_error:
        return ""
    interesting: list[str] = []
    seen: set[str] = set()
    keep_prefixes = (
        "Parsing code at:",
        "[+] Applying default overlays",
        "ERROR ReachingDefPass",
        "ERROR ",
        "Exception in thread",
        "Caused by:",
        "java.",
        "scala.",
        "io.shiftleft",
        "io.joern",
        "key not found",
        "OssDataFlow",
    )
    for raw_line in raw_error.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line in seen:
            continue
        if any(line.startswith(prefix) or prefix in line for prefix in keep_prefixes):
            interesting.append(line)
            seen.add(line)
        if len(interesting) >= 24:
            break
    if not interesting:
        return raw_error[:max_chars]
    text = "\n".join(interesting)
    if len(text) > max_chars:
        text = text[: max_chars - 80].rstrip() + "\n... <overlay diagnostic truncated> ..."
    return text


def _looks_like_overlay_failure(detail: str) -> bool:
    return any(marker in detail for marker in _OVERLAY_FAILURE_MARKERS)


def _is_terminal_joern_failure(payload: dict[str, Any]) -> bool:
    error_kind = str(payload.get("error_kind", "")).strip()
    # Overlay failures are only terminal when the whole CPG is unusable
    # (structural mode is not viable).  When ``joern_structural_ok=True`` we
    # still have working structural queries; the per-op capability guard in
    # the client (``joern_dataflow_ok is False``) handles the dataflow ones.
    if error_kind == "overlay_failure":
        return not bool(payload.get("joern_structural_ok", False))
    # Per-op query failures (e.g. NumberFormatException, query_failure) must
    # NOT poison the whole client — other queries on the same CPG may still
    # succeed.  We only mark the client terminal when the CPG itself cannot
    # be loaded or when Joern is missing/unreachable.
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


def _summarize_joern_error(detail: str) -> str:
    selected = _select_joern_error_lines(detail, max_lines=2)
    if selected:
        return " | ".join(selected)
    return "joern command failed"


def _build_joern_error_excerpt(detail: str, *, max_lines: int = 3) -> list[str]:
    return _select_joern_error_lines(detail, max_lines=max_lines, keep_order=True)


def _select_joern_error_lines(
    detail: str,
    *,
    max_lines: int = 3,
    keep_order: bool = False,
) -> list[str]:
    candidates: list[tuple[int, str]] = []
    seen: set[str] = set()
    line_index = 0
    for raw_line in detail.splitlines():
        line = raw_line.strip()
        if not line or line in {_JSON_START, _JSON_END}:
            continue
        if line.startswith("{") and line.endswith("}"):
            continue
        if _is_noisy_joern_line(line):
            continue
        normalized = line[:220]
        if normalized in seen:
            continue
        seen.add(normalized)
        candidates.append((line_index, normalized))
        line_index += 1

    if not candidates:
        return []

    if keep_order:
        ranked = sorted(candidates, key=lambda item: (_joern_error_line_priority(item[1]), item[0]))
        selected = sorted(ranked[:max_lines], key=lambda item: item[0])
    else:
        selected = sorted(candidates, key=lambda item: _joern_error_line_priority(item[1]))[:max_lines]
    return [line for _, line in selected]


def _is_noisy_joern_line(line: str) -> bool:
    lowered = line.lower()
    if lowered.startswith("executing /tmp/") and line.endswith(".sc"):
        return True
    if lowered.startswith("script finished successfully"):
        return True
    if lowered.startswith("welcome to the joern shell"):
        return True
    if lowered.startswith("loading cpg from"):
        return True
    if lowered.startswith("loading base cpg from"):
        return True
    if lowered.startswith("loading semanticcpg from"):
        return True
    if lowered.startswith("creating working copy of cpg"):
        return True
    if lowered.startswith("creating project ") and " for cpg at " in lowered:
        return True
    if "project with name " in lowered and " already exists" in lowered:
        return True
    if lowered in {"1 error found", "2 errors found", "3 errors found"}:
        return True
    if line in {"|^", "^", "|"}:
        return True
    return False


def _joern_error_line_priority(line: str) -> tuple[int, int]:
    lowered = line.lower()
    if (
        "numberformatexception" in lowered
        or "classcastexception" in lowered
        or "nullpointerexception" in lowered
        or " for input string: \"some(" in lowered
    ):
        rank = 0
    elif "error during compilation" in lowered:
        rank = 0
    elif "exception" in lowered or lowered.startswith("java.") or "caused by" in lowered:
        rank = 0
    elif "failed" in lowered or lowered.startswith("error"):
        rank = 1
    elif "not found" in lowered or "missing" in lowered or "unsupported" in lowered:
        rank = 2
    else:
        rank = 3
    return (rank, len(line))


def _indent_scala_block(block: str, *, spaces: int = 2) -> str:
    prefix = " " * spaces
    lines = block.strip("\n").splitlines()
    return "\n".join(f"{prefix}{line}" if line else "" for line in lines)


def _esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')
