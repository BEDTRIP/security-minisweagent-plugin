"""Infrastructure-oriented index lifecycle management."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from pathlib import Path
from typing import Any

from minisweagent.security.models import IndexStatus

logger = logging.getLogger("security.indexing")

_SYSTEM_DIRS = {
    ".mini-swe-agent",
    ".mcp-vector-search",
}

_TEXT_EXTENSIONS = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".html",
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


class IndexCoordinator:
    """Maintain a lightweight file snapshot and trigger MVS indexing when available."""

    def __init__(
        self,
        *,
        snapshot_dir_name: str = ".mini-swe-agent",
        snapshot_file_name: str = "security-index.json",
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
        joern_enabled: bool = False,
        joern_mode: str = "",
        joern_container_runtime_path: str = "/opt/joern",
        joern_container_cache_path: str = "/opt/joern-cache",
        joern_bootstrap_timeout: int = 900,
        joern_query_timeout: int = 180,
    ):
        self.snapshot_dir_name = snapshot_dir_name
        self.snapshot_file_name = snapshot_file_name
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
        self.joern_enabled = joern_enabled
        self.joern_mode = joern_mode
        self.joern_container_runtime_path = joern_container_runtime_path
        self.joern_container_cache_path = joern_container_cache_path
        self.joern_bootstrap_timeout = joern_bootstrap_timeout
        self.joern_query_timeout = joern_query_timeout

    def _effective_joern_mode(self) -> str:
        """Return the explicit Joern mode without inheriting MVS-only modes.

        Joern only knows ``""`` (host) or ``"docker_exec"``.  When MVS is
        running in ``rpc_server`` mode (a sidecar that is unrelated to Joern)
        we must not propagate it to the Joern client.
        """
        if self.joern_mode:
            return self.joern_mode
        if self.mvs_mode == "docker_exec":
            return "docker_exec"
        return ""

    def ensure_index(self, project_root: Path, *, force: bool = False) -> IndexStatus:
        if self.mvs_mode in {"docker_exec", "rpc_server"}:
            return self._ensure_container_index(project_root, force=force)
        snapshot_path = project_root / self.snapshot_dir_name / self.snapshot_file_name
        snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        previous_snapshot = self._load_snapshot(snapshot_path)
        current_snapshot = self._build_snapshot(project_root)
        previous_files = previous_snapshot.get("files", {}) if previous_snapshot else {}
        current_files = current_snapshot["files"]
        changed_files = sorted(
            path for path, payload in current_files.items() if previous_files.get(path, {}).get("sha256") != payload["sha256"]
        )
        removed_files = sorted(path for path in previous_files if path not in current_files)
        created = previous_snapshot is None
        updated = created or bool(changed_files or removed_files)
        stale_files = len(changed_files) + len(removed_files)
        persisted_snapshot = {
            "project_root": str(project_root),
            "backend": "metadata_snapshot",
            "indexed_files": len(current_files),
            "files": current_files,
        }
        snapshot_path.write_text(json.dumps(persisted_snapshot, indent=2), encoding="utf-8")

        # Attempt MVS indexing lazily when the library is available.
        # ``force`` bypasses the snapshot-diff gate and asks MVS to refresh
        # even when the lightweight metadata snapshot is unchanged.
        mvs_active = False
        joern_active = False
        joern_result: dict[str, Any] = {}
        if updated or force:
            mvs_result = self._try_mvs_index(project_root, force=force)
            mvs_active = bool(mvs_result.get("ok"))
            joern_result = self._try_joern_index(project_root, force=force)
            joern_active = bool(joern_result.get("joern_structural_ok", joern_result.get("ok")))

        backend = "mvs" if mvs_active else "joern" if joern_active else "metadata_snapshot"
        return IndexStatus(
            exists=previous_snapshot is not None,
            created=created,
            updated=updated,
            indexed_files=len(current_files),
            stale_files=stale_files,
            changed_files=[*changed_files, *removed_files],
            snapshot_path=str(snapshot_path),
            backend=backend,
            metadata={
                "project_root": str(project_root),
                "mvs_active": mvs_active,
                "forced": force,
                "joern_active": joern_active,
                "joern_status": joern_result.get("status", ""),
                "joern_error": joern_result.get("error", ""),
                "joern_health_ok": bool(joern_result.get("health_ok", joern_result.get("stats_ok", False))),
                "joern_health_phase": joern_result.get("health_phase", joern_result.get("phase", "")),
                "joern_stats_ok": bool(joern_result.get("stats_ok", False)),
                "joern_stats_error": str(joern_result.get("stats_error", "") or "")[:240],
                "joern_cpg_path": joern_result.get("cpg_path", ""),
                "joern_cache_key": joern_result.get("cache_key", ""),
                "joern_file_count": int(joern_result.get("file_count", 0) or 0),
                "joern_method_count": int(joern_result.get("method_count", 0) or 0),
                "joern_call_count": int(joern_result.get("call_count", 0) or 0),
                "joern_language": str(joern_result.get("language", "") or ""),
                "joern_requested_language": str(joern_result.get("requested_language", "") or ""),
                "joern_language_reason": str(joern_result.get("language_reason", "") or ""),
                "joern_structural_ok": bool(joern_result.get("joern_structural_ok", False)),
                "joern_dataflow_ok": bool(joern_result.get("joern_dataflow_ok", False)),
                "joern_load_mode": str(joern_result.get("joern_load_mode", "") or ""),
            },
        )

    def _ensure_container_index(self, project_root: Path, *, force: bool = False) -> IndexStatus:
        mvs_result = self._try_mvs_index(project_root, force=force)
        mvs_active = bool(mvs_result.get("ok"))
        joern_result = self._try_joern_index(project_root, force=force)
        joern_active = bool(joern_result.get("joern_structural_ok", joern_result.get("ok")))
        return IndexStatus(
            exists=False,
            created=False,
            updated=force or mvs_active or joern_active,
            indexed_files=int(mvs_result.get("files_processed", 0) or 0),
            stale_files=0,
            changed_files=[],
            snapshot_path="",
            backend="mvs" if mvs_active else "joern" if joern_active else "metadata_snapshot",
            metadata={
                "project_root": str(project_root),
                "mvs_active": mvs_active,
                "forced": force,
                "container_mode": True,
                "chunks_indexed": int(mvs_result.get("chunks_indexed", 0) or 0),
                "mvs_status": mvs_result.get("status", ""),
                "mvs_error": mvs_result.get("error", ""),
                "joern_active": joern_active,
                "joern_status": joern_result.get("status", ""),
                "joern_error": joern_result.get("error", ""),
                "joern_health_ok": bool(joern_result.get("health_ok", joern_result.get("stats_ok", False))),
                "joern_health_phase": joern_result.get("health_phase", joern_result.get("phase", "")),
                "joern_stats_ok": bool(joern_result.get("stats_ok", False)),
                "joern_stats_error": str(joern_result.get("stats_error", "") or "")[:240],
                "joern_cpg_path": joern_result.get("cpg_path", ""),
                "joern_cache_key": joern_result.get("cache_key", ""),
                "joern_file_count": int(joern_result.get("file_count", 0) or 0),
                "joern_method_count": int(joern_result.get("method_count", 0) or 0),
                "joern_call_count": int(joern_result.get("call_count", 0) or 0),
                "joern_language": str(joern_result.get("language", "") or ""),
                "joern_requested_language": str(joern_result.get("requested_language", "") or ""),
                "joern_language_reason": str(joern_result.get("language_reason", "") or ""),
                "joern_structural_ok": bool(joern_result.get("joern_structural_ok", False)),
                "joern_dataflow_ok": bool(joern_result.get("joern_dataflow_ok", False)),
                "joern_load_mode": str(joern_result.get("joern_load_mode", "") or ""),
            },
        )

    def _try_mvs_index(self, project_root: Path, *, force: bool = False) -> dict[str, Any]:
        """Attempt to trigger MVS indexing and return structured status."""
        try:
            from minisweagent.security.backends.mvs_client import (
                MvsClient,
                create_mvs_client,
                mvs_host_project_root_available,
            )

            if self.mvs_mode in {"docker_exec", "rpc_server"}:
                mvs_repo = Path(self.mvs_repo_path) if self.mvs_repo_path else None
                client = create_mvs_client(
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
                result = asyncio.run(client.ensure_indexed(project_root, force=force))
                if result.get("ok"):
                    result_payload = result.get("result") or {}
                    files_processed = result.get("files_processed", 0) or result_payload.get("files_processed", 0)
                    chunks_indexed = result.get("chunks_indexed", 0) or result_payload.get("chunks_indexed", 0)
                    refresh_kind = "full reindex" if force else "incremental refresh"
                    file_label = "files indexed" if force else "files processed this run"
                    chunk_label = "chunks indexed" if force else "chunks updated this run"
                    logger.info(
                        "%s MVS %s for %s: %s %s, %s %s (force=%s)",
                        "RPC" if self.mvs_mode == "rpc_server" else "Container",
                        refresh_kind,
                        project_root,
                        files_processed,
                        file_label,
                        chunks_indexed,
                        chunk_label,
                        force,
                    )
                return result

            if not mvs_host_project_root_available(project_root):
                logger.debug("MVS indexing skipped (project not on host FS): %s", project_root)
                return {"ok": False, "error": "project_not_on_host"}

            mvs_repo = Path(self.mvs_repo_path) if self.mvs_repo_path else None
            if not MvsClient.is_available(mvs_repo):
                return {"ok": False, "error": "mvs_unavailable"}

            client = create_mvs_client(project_root, mvs_repo_path=mvs_repo)

            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    # Schedule as a background task; don't block the sync caller.
                    loop.create_task(client.ensure_indexed(project_root, force=force))
                    logger.info("MVS indexing scheduled as background task for %s", project_root)
                else:
                    loop.run_until_complete(client.ensure_indexed(project_root, force=force))
                    logger.info("MVS indexing complete for %s", project_root)
            except RuntimeError:
                asyncio.run(client.ensure_indexed(project_root, force=force))
                logger.info("MVS indexing complete for %s", project_root)

            return {"ok": True}
        except Exception as exc:
            logger.warning("MVS indexing skipped: %s", exc)
            return {"ok": False, "error": str(exc)}

    def _try_joern_index(self, project_root: Path, *, force: bool = False) -> dict[str, Any]:
        if not self.joern_enabled:
            return {"ok": False, "status": "disabled", "error": ""}
        try:
            from minisweagent.security.backends.joern_client import create_joern_client

            joern_mode = self._effective_joern_mode()
            use_container_heuristic = joern_mode == "docker_exec" and self.execution_env is not None
            joern_language_info = (
                {"language": "", "reason": "container_project_scan"}
                if use_container_heuristic
                else self._detect_joern_language(project_root)
            )
            client = create_joern_client(
                project_root,
                joern_mode=joern_mode,
                execution_env=self.execution_env,
                container_runtime_path=self.joern_container_runtime_path,
                container_cache_path=self.joern_container_cache_path,
                bootstrap_timeout=self.joern_bootstrap_timeout,
                query_timeout=self.joern_query_timeout,
                joern_language=joern_language_info.get("language", ""),
            )
            result = asyncio.run(client.ensure_indexed(project_root, force=force))
            if joern_language_info.get("language") and not result.get("requested_language"):
                result["requested_language"] = str(joern_language_info.get("language", "") or "")
            if joern_language_info.get("reason") and not result.get("language_reason"):
                result["language_reason"] = str(joern_language_info.get("reason", "") or "")
            if result.get("ok"):
                if result.get("stats_ok"):
                    logger.info(
                        "Joern CPG ready for %s: %s files, %s methods, %s calls language=%s requested=%s load_mode=%s structural_ok=%s dataflow_ok=%s (%s)",
                        project_root,
                        result.get("file_count", 0),
                        result.get("method_count", 0),
                        result.get("call_count", 0),
                        result.get("language", ""),
                        result.get("requested_language", ""),
                        result.get("joern_load_mode", "full"),
                        result.get("joern_structural_ok", False),
                        result.get("joern_dataflow_ok", True),
                        result.get("cpg_path", ""),
                    )
                else:
                    logger.info("Joern CPG ready for %s: %s", project_root, result.get("cpg_path", ""))
            elif result.get("cpg_path"):
                logger.warning(
                    "Joern indexed but unhealthy for %s: phase=%s error=%s files=%s methods=%s calls=%s language=%s requested=%s load_mode=%s structural_ok=%s dataflow_ok=%s",
                    project_root,
                    result.get("health_phase", result.get("phase", "")),
                    result.get("error", ""),
                    result.get("file_count", 0),
                    result.get("method_count", 0),
                    result.get("call_count", 0),
                    result.get("language", ""),
                    result.get("requested_language", ""),
                    result.get("joern_load_mode", ""),
                    result.get("joern_structural_ok", False),
                    result.get("joern_dataflow_ok", False),
                )
            return result
        except Exception as exc:
            logger.warning("Joern indexing skipped: %s", exc)
            return {"ok": False, "status": "error", "error": str(exc)}

    def _load_snapshot(self, snapshot_path: Path) -> dict | None:
        if not snapshot_path.exists():
            return None
        try:
            return json.loads(snapshot_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def _build_snapshot(self, project_root: Path) -> dict[str, dict[str, str]]:
        files: dict[str, dict[str, str]] = {}
        for path, relative in self._iter_project_files(project_root, allowed_extensions=_TEXT_EXTENSIONS):
            relative_path = str(relative)
            files[relative_path] = {
                "sha256": self._sha256(path),
                "size": str(path.stat().st_size),
            }
        return {"files": files}

    def _iter_project_files(
        self,
        project_root: Path,
        *,
        allowed_extensions: set[str],
    ):
        excluded_dirs = _SYSTEM_DIRS | {self.snapshot_dir_name}
        for path in project_root.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(project_root)
            if any(part in excluded_dirs for part in relative.parts):
                continue
            if any(part.startswith(".") for part in relative.parts):
                continue
            if path.suffix.lower() not in allowed_extensions:
                continue
            yield path, relative

    def _detect_joern_language(self, project_root: Path) -> dict[str, Any]:
        extension_scores: dict[str, int] = {language: 0 for language in _JOERN_LANGUAGE_EXTENSION_WEIGHTS}
        language_file_counts: dict[str, int] = {language: 0 for language in _JOERN_LANGUAGE_EXTENSION_WEIGHTS}
        supported_extensions = {
            extension
            for weights in _JOERN_LANGUAGE_EXTENSION_WEIGHTS.values()
            for extension in weights
        }
        for path, _relative in self._iter_project_files(project_root, allowed_extensions=supported_extensions):
            suffix = path.suffix.lower()
            for language, weights in _JOERN_LANGUAGE_EXTENSION_WEIGHTS.items():
                weight = weights.get(suffix)
                if weight:
                    extension_scores[language] += weight
                    language_file_counts[language] += 1
        ranked = sorted(
            extension_scores.items(),
            key=lambda item: (
                item[1],
                language_file_counts[item[0]],
                -_JOERN_LANGUAGE_PRIORITY.index(item[0]),
            ),
            reverse=True,
        )
        if not ranked or ranked[0][1] < _JOERN_LANGUAGE_MIN_SCORE:
            return {"language": "", "reason": "insufficient_supported_files"}
        best_language, best_score = ranked[0]
        second_score = ranked[1][1] if len(ranked) > 1 else 0
        if self._language_scores_are_ambiguous(extension_scores, language_file_counts, best_language=best_language):
            return {"language": "", "reason": "ambiguous_language_mix"}
        return {
            "language": best_language,
            "reason": f"{best_language}_score={best_score};next_best={second_score}",
        }

    def _language_scores_are_ambiguous(
        self,
        extension_scores: dict[str, int],
        language_file_counts: dict[str, int],
        *,
        best_language: str,
    ) -> bool:
        best_score = int(extension_scores.get(best_language, 0) or 0)
        if best_score < _JOERN_LANGUAGE_MIN_SCORE:
            return True
        sorted_scores = sorted(extension_scores.values(), reverse=True)
        second_score = sorted_scores[1] if len(sorted_scores) > 1 else 0
        if second_score and best_score < int(second_score * _JOERN_LANGUAGE_SCORE_MARGIN):
            return True
        if best_language == "c":
            ruby_score = int(extension_scores.get("rubysrc", 0) or 0)
            ruby_files = int(language_file_counts.get("rubysrc", 0) or 0)
            c_files = int(language_file_counts.get("c", 0) or 0)
            # Mixed Ruby/C repos like mruby should fall back to auto-detect unless C is clearly dominant.
            if ruby_score and ruby_files and c_files and ruby_score * 2 >= best_score:
                return True
        return False

    def _sha256(self, path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
        return digest.hexdigest()
