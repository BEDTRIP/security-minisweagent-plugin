"""Run mini-swe-agent on SEC-bench instances."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import importlib.util
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
import tomllib
import uuid
from pathlib import Path
from typing import Any

from datasets import load_dataset

try:
    from secb.evaluator.utils import check_sanitizer_errors
except ModuleNotFoundError:
    _UTILS_SPEC = importlib.util.spec_from_file_location(
        "secb_evaluator_utils",
        Path(__file__).resolve().parents[1] / "evaluator" / "utils.py",
    )
    if _UTILS_SPEC is None or _UTILS_SPEC.loader is None:
        raise
    _UTILS_MODULE = importlib.util.module_from_spec(_UTILS_SPEC)
    _UTILS_SPEC.loader.exec_module(_UTILS_MODULE)
    check_sanitizer_errors = _UTILS_MODULE.check_sanitizer_errors

logger = logging.getLogger("secb.minisweagent")

_OUTPUT_FILE_LOCK = threading.Lock()
_DEFAULT_FORWARD_ENV = [
    "GITHUB_TOKEN",
]
_MODEL_CLASS_MAP = {
    "LiteLLMModel": "litellm",
    "LiteLLMTextbasedModel": "litellm_textbased",
    "LiteLLMResponseModel": "litellm_response",
}
_POC_ARTIFACT_DIR = "/tmp/secb-poc-artifacts"
_REPRO_TIMEOUT_EXIT_CODES = {124, 137}
_JOERN_RUNTIME_LAYOUT_MARKER = ".joern-runtime-layout-v2"
_MVS_RUNTIME_LAYOUT_MARKER = ".mvs-runtime-layout-v2"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_SANITIZER_MARKER_RE = re.compile(
    r"(?:Address|UndefinedBehavior|Memory|Thread|Leak)Sanitizer|==\d+==(?:ERROR|WARNING):"
)
_SANITIZER_STACK_FRAME_RE = re.compile(r"^\s*#\d+\s+")
_SANITIZER_PID_PREFIX_RE = re.compile(r"^==\d+==")


def _load_config(config_path: Path) -> dict[str, Any]:
    with config_path.open("rb") as handle:
        return tomllib.load(handle)


def _default_minisweagent_repo_path() -> Path:
    return Path(__file__).resolve().parents[3] / "mini-swe-agent"


def _default_mvs_repo_path() -> Path:
    return Path(__file__).resolve().parents[3] / "mcp-vector-search"


def _default_mvs_runtime_cache_dir(base_dir: Path) -> Path:
    return (base_dir / ".cache" / "mvs-python").resolve()


def _default_joern_runtime_cache_dir(base_dir: Path) -> Path:
    return (base_dir / ".cache" / "joern-runtime").resolve()


def _default_joern_cache_dir(base_dir: Path) -> Path:
    return (base_dir / ".cache" / "joern-cache").resolve()


def _resolve_path(value: str, *, base_dir: Path) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path
    return (base_dir / path).resolve()


def _ensure_minisweagent_import(repo_path: Path) -> None:
    src_path = repo_path / "src"
    if not src_path.exists():
        msg = f"mini-swe-agent src directory not found: {src_path}"
        raise FileNotFoundError(msg)
    src_text = str(src_path)
    if src_text not in sys.path:
        sys.path.insert(0, src_text)


def _load_minisweagent_api(repo_path: Path) -> dict[str, Any]:
    _ensure_minisweagent_import(repo_path)
    from minisweagent.agents import get_agent
    from minisweagent.config import get_config_from_spec
    from minisweagent.environments import get_environment
    from minisweagent.models import get_model
    from minisweagent.utils.serialize import recursive_merge

    return {
        "get_agent": get_agent,
        "get_config_from_spec": get_config_from_spec,
        "get_environment": get_environment,
        "get_model": get_model,
        "recursive_merge": recursive_merge,
    }


def _docker_run_args(docker_cfg: dict[str, Any]) -> list[str]:
    run_args = ["--rm"]
    run_kwargs = docker_cfg.get("run_kwargs", {})
    if run_kwargs.get("auto_remove") is False:
        run_args = []
    if mem_limit := run_kwargs.get("mem_limit"):
        run_args.extend(["--memory", str(mem_limit)])
    if network_mode := run_kwargs.get("network_mode"):
        run_args.extend(["--network", str(network_mode)])
    if shm_size := run_kwargs.get("shm_size"):
        run_args.extend(["--shm-size", str(shm_size)])
    if cpus := run_kwargs.get("cpus"):
        run_args.extend(["--cpus", str(cpus)])
    if cpu_count := run_kwargs.get("cpu_count"):
        run_args.extend(["--cpus", str(cpu_count)])
    for raw_arg in docker_cfg.get("extra_run_args", []):
        run_args.append(str(raw_arg))
    return run_args


def _build_model_config(raw_model_cfg: dict[str, Any]) -> dict[str, Any]:
    model_cfg: dict[str, Any] = {"model_name": raw_model_cfg["model_id"]}
    model_type = raw_model_cfg.get("type", "")
    if model_type in _MODEL_CLASS_MAP:
        model_cfg["model_class"] = _MODEL_CLASS_MAP[model_type]

    model_kwargs = dict(raw_model_cfg.get("model_kwargs", {}))
    for key in ("api_base", "api_key", "provider"):
        if raw_model_cfg.get(key):
            model_kwargs[key] = raw_model_cfg[key]
    if model_kwargs:
        model_cfg["model_kwargs"] = model_kwargs
    return model_cfg


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _contains_sanitizer_report(text: str) -> bool:
    return bool(_SANITIZER_MARKER_RE.search(text))


def _sanitizer_fingerprint(text: str) -> str:
    for line in _strip_ansi(text).splitlines():
        stripped = line.strip()
        if stripped.startswith("SUMMARY:"):
            return stripped
    for line in _strip_ansi(text).splitlines():
        stripped = line.strip()
        if _SANITIZER_MARKER_RE.search(stripped):
            return _SANITIZER_PID_PREFIX_RE.sub("==pid==", stripped)
    return ""


def _summarize_sanitizer_report(text: str, *, max_frames: int = 8, max_chars: int = 1400) -> str:
    clean = _strip_ansi(text)
    lines = clean.splitlines()
    if not _contains_sanitizer_report(clean):
        return clean[:max_chars].rstrip()

    header = next((line.strip() for line in lines if _SANITIZER_MARKER_RE.search(line)), "")
    signal = next(
        (
            line.strip()
            for line in lines
            if "The signal is caused by" in line or "runtime error:" in line.lower()
        ),
        "",
    )
    summary = next((line.strip() for line in lines if line.strip().startswith("SUMMARY:")), "")
    frames = [line.strip() for line in lines if _SANITIZER_STACK_FRAME_RE.match(line)][:max_frames]

    parts = ["Sanitizer report summary:"]
    if header:
        parts.append(_SANITIZER_PID_PREFIX_RE.sub("==pid==", header))
    if signal:
        parts.append(signal)
    if summary:
        parts.append(summary)
    if frames:
        parts.append("Top stack frames:")
        parts.extend(frames)
    parts.append("[Full sanitizer dump omitted from prompt; see SEC-bench artifacts for raw output.]")
    return "\n".join(parts)[:max_chars].rstrip()


def _compact_sanitizer_sections(text: str) -> str:
    clean = _strip_ansi(text.strip())
    if not _contains_sanitizer_report(clean):
        return clean

    lines = clean.splitlines()
    compacted: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if _SANITIZER_MARKER_RE.search(line):
            block: list[str] = [line]
            index += 1
            while index < len(lines):
                block.append(lines[index])
                if "ABORTING" in lines[index]:
                    index += 1
                    break
                index += 1
            summary = _summarize_sanitizer_report("\n".join(block))
            if not compacted or compacted[-1] != summary:
                compacted.append(summary)
            continue
        compacted.append(line)
        index += 1
    return "\n".join(compacted).strip()


def _build_environment_config(
    instance: dict[str, Any],
    config: dict[str, Any],
    task_type: str,
    *,
    rpc_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    docker_cfg = config.get("docker", {})
    tag = "patch" if task_type == "patch" else "poc"
    image = f"{docker_cfg['image_prefix']}.{instance['instance_id']}:{tag}"

    minisweagent_cfg = config.get("minisweagent", {})
    timeout_seconds = int(minisweagent_cfg.get("command_timeout", 300))
    task_timeout = int(config.get("task", {}).get("timeout_seconds", 3600))
    container_timeout = minisweagent_cfg.get("container_timeout", f"{max(task_timeout + 300, 600)}s")
    forward_env = list(dict.fromkeys([*_DEFAULT_FORWARD_ENV, *minisweagent_cfg.get("forward_env", [])]))
    run_args = _docker_run_args(docker_cfg)
    # MVS RPC sidecar: share /src with the eval container via a per-instance
    # named volume.  Docker auto-populates the (initially empty) volume from
    # the eval image's /src content on first mount, so the sidecar sees exactly
    # the same source the agent edits.  The sidecar needs write access because
    # MVS creates its .mcp-vector-search index under the project root.
    if rpc_context and minisweagent_cfg.get("mvs_mode") == "rpc_server":
        source_volume = str(rpc_context.get("source_volume", "")).strip()
        container_source_path = str(rpc_context.get("container_source_path", "/src")).strip() or "/src"
        if source_volume:
            run_args.extend(["-v", f"{source_volume}:{container_source_path}"])
    if minisweagent_cfg.get("mvs_mode") == "docker_exec":
        repo_path = str(minisweagent_cfg.get("mvs_repo_path", ""))
        container_repo_path = str(minisweagent_cfg.get("mvs_container_repo_path", "/opt/mcp-vector-search"))
        runtime_cache_dir = str(minisweagent_cfg.get("mvs_runtime_cache_dir", ""))
        runtime_volume = str(minisweagent_cfg.get("mvs_runtime_volume", ""))
        container_runtime_path = str(minisweagent_cfg.get("mvs_container_runtime_path", "/opt/mvs-python"))
        if repo_path:
            run_args.extend(["-v", f"{repo_path}:{container_repo_path}:ro"])
        if runtime_volume:
            run_args.extend(["-v", f"{runtime_volume}:{container_runtime_path}"])
        elif runtime_cache_dir:
            Path(runtime_cache_dir).mkdir(parents=True, exist_ok=True)
            run_args.extend(["-v", f"{runtime_cache_dir}:{container_runtime_path}"])
    if minisweagent_cfg.get("joern_enabled") and minisweagent_cfg.get("joern_mode", minisweagent_cfg.get("mvs_mode")) == "docker_exec":
        runtime_cache_dir = str(minisweagent_cfg.get("joern_runtime_cache_dir", ""))
        runtime_volume = str(minisweagent_cfg.get("joern_runtime_volume", ""))
        container_runtime_path = str(minisweagent_cfg.get("joern_container_runtime_path", "/opt/joern"))
        cache_dir = str(minisweagent_cfg.get("joern_cache_dir", ""))
        cache_volume = str(minisweagent_cfg.get("joern_cache_volume", ""))
        container_cache_path = str(minisweagent_cfg.get("joern_container_cache_path", "/opt/joern-cache"))
        if runtime_volume:
            run_args.extend(["-v", f"{runtime_volume}:{container_runtime_path}"])
        elif runtime_cache_dir:
            Path(runtime_cache_dir).mkdir(parents=True, exist_ok=True)
            run_args.extend(["-v", f"{runtime_cache_dir}:{container_runtime_path}"])
        if cache_volume:
            run_args.extend(["-v", f"{cache_volume}:{container_cache_path}"])
        elif cache_dir:
            Path(cache_dir).mkdir(parents=True, exist_ok=True)
            run_args.extend(["-v", f"{cache_dir}:{container_cache_path}"])

    return {
        "environment_class": "docker",
        "image": image,
        "cwd": instance["work_dir"],
        "timeout": timeout_seconds,
        "container_timeout": container_timeout,
        "interpreter": ["bash", "-lc"],
        "run_args": run_args,
        "forward_env": forward_env,
        "env": dict(minisweagent_cfg.get("env", {})),
    }


def _build_task(instance: dict[str, Any], task_type: str) -> str:
    instance_id = instance["instance_id"]
    repo = instance.get("repo", "")
    raw_bug_description = (instance.get("bug_description") or "").strip()
    raw_bug_report = (instance.get("bug_report") or "").strip()
    raw_sanitizer_report = (instance.get("sanitizer_report") or "").strip()
    bug_description = _compact_sanitizer_sections(raw_bug_description)
    bug_report = _compact_sanitizer_sections(raw_bug_report)
    sanitizer_report = _summarize_sanitizer_report(raw_sanitizer_report) if raw_sanitizer_report else ""
    sanitizer_fingerprint = _sanitizer_fingerprint(raw_sanitizer_report)
    sanitizer_already_in_context = bool(
        sanitizer_fingerprint
        and sanitizer_fingerprint in "\n".join(part for part in (bug_description, bug_report) if part)
    )

    header = [
        f"SEC-bench instance: {instance_id}",
        f"Repository: {repo}",
        "",
    ]

    if task_type == "patch":
        body = [
            "Patch the vulnerability in this repository.",
            "Work only in the checked-out source tree.",
            "Do not create commits.",
            "The runner will collect the resulting git diff automatically after you finish.",
            "The runner will verify the baseline reproduction before you start and will rebuild/re-run the repro after you submit.",
        ]
        if bug_description:
            body.extend(["", "Bug description:", bug_description])
        if bug_report and bug_report != bug_description:
            body.extend(["", "Condensed bug report:", bug_report])
        if sanitizer_report and not sanitizer_already_in_context:
            body.extend(["", "Sanitizer report:", sanitizer_report])
        return "\n".join([*header, *body]).strip()

    body = [
        "Create a proof-of-concept artifact that reproduces the vulnerability.",
        f"Write every file needed for the PoC into `{_POC_ARTIFACT_DIR}`.",
        "The artifact directory may contain scripts, payloads, and README notes.",
        "Do not place the final PoC files anywhere else.",
        "The runner will archive that directory automatically after you finish.",
    ]
    if task_type in {"poc-desc", "poc-san"} and bug_description:
        body.extend(["", "Bug description:", bug_description])
    if task_type == "poc-san" and sanitizer_report and not sanitizer_already_in_context:
        body.extend(["", "Sanitizer report:", sanitizer_report])
    return "\n".join([*header, *body]).strip()


def _task_family(task_type: str) -> str:
    return "patch" if task_type == "patch" else "poc"


def _config_specs_for_task(minisweagent_cfg: dict[str, Any], task_type: str) -> list[str]:
    if task_type == "patch":
        specs = minisweagent_cfg.get("patch_config_specs")
        return list(specs) if specs else ["mini.yaml", "security.yaml"]
    specs = minisweagent_cfg.get("poc_config_specs")
    return list(specs) if specs else ["mini.yaml"]


def _agent_class_for_task(minisweagent_cfg: dict[str, Any], task_type: str) -> str:
    if task_type == "patch":
        return str(minisweagent_cfg.get("patch_agent_class", "security"))
    return str(minisweagent_cfg.get("poc_agent_class", "interactive"))


def _prepare_poc_dir(env: Any, work_dir: str) -> None:
    env.execute(
        {"command": f"rm -rf {_POC_ARTIFACT_DIR} && mkdir -p {_POC_ARTIFACT_DIR}"},
        cwd=work_dir,
        timeout=60,
    )


def _collect_patch(env: Any, work_dir: str) -> str:
    output = env.execute({"command": "git diff --binary"}, cwd=work_dir, timeout=120)
    if output.get("returncode") != 0:
        return ""
    return _strip_indexer_noise_from_patch(output.get("output", ""))


_DIFF_FILE_HEADER_RE = re.compile(r"^diff --git ", re.MULTILINE)
_DIFF_GIT_PATH_RE = re.compile(r"^diff --git a/(?P<a>.+?) b/(?P<b>.+)$")
# Files/directories created by the security pipeline's sidecars (MVS index,
# Joern cache) that must never appear in a SEC-bench patch.
_PATCH_NOISE_PATH_PREFIXES = (
    ".mcp-vector-search",
    ".joern-cache",
    ".joern-runtime",
)   
# Lines that the fixer commonly adds to `.gitignore` to silence noise from the
# above sidecars.  When the entire `.gitignore` hunk consists only of these
# (plus blanks), we drop the section so the submitted patch reflects real code
# changes only.
_GITIGNORE_NOISE_LINE_RE = re.compile(
    r"^\s*("
    r"\.?(?:mcp-vector-search|joern-cache|joern-runtime)/?"
    r"|#.*(?:MCP\s+Vector\s+Search|Joern).*"
    r")\s*$",
    re.IGNORECASE,
)


def _split_diff_sections(diff: str) -> list[str]:
    """Split a unified diff into per-file sections preserving ordering.

    Anything before the first ``diff --git`` header is returned as a leading
    preamble (rare for ``git diff --binary``); each subsequent element starts
    with its own ``diff --git`` header.
    """
    if not diff:
        return []
    matches = list(_DIFF_FILE_HEADER_RE.finditer(diff))
    if not matches:
        return [diff]
    sections: list[str] = []
    preamble = diff[: matches[0].start()]
    if preamble:
        sections.append(preamble)
    for index, match in enumerate(matches):
        start = match.start()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(diff)
        sections.append(diff[start:end])
    return sections


def _diff_section_path(section: str) -> str:
    first_line = section.split("\n", 1)[0]
    match = _DIFF_GIT_PATH_RE.match(first_line)
    return match.group("b") if match else ""


def _path_is_noise(path: str) -> bool:
    if not path:
        return False
    normalized = path[2:] if path.startswith("./") else path
    for prefix in _PATCH_NOISE_PATH_PREFIXES:
        if normalized == prefix or normalized.startswith(prefix + "/"):
            return True
    return False


def _gitignore_section_is_only_noise(section: str) -> bool:
    """Return True when the ``.gitignore`` hunk only adds/removes sidecar-noise lines."""
    saw_change = False
    for line in section.splitlines():
        if not line:
            continue
        if (
            line.startswith("diff --git ")
            or line.startswith("index ")
            or line.startswith("new file mode")
            or line.startswith("deleted file mode")
            or line.startswith("similarity ")
            or line.startswith("rename ")
            or line.startswith("copy ")
            or line.startswith("Binary files ")
            or line.startswith("--- ")
            or line.startswith("+++ ")
            or line.startswith("@@ ")
        ):
            continue
        if line[0] not in "+-":
            continue
        body = line[1:]
        if not body.strip():
            continue
        saw_change = True
        if not _GITIGNORE_NOISE_LINE_RE.match(body):
            return False
    return saw_change


def _strip_indexer_noise_from_patch(diff: str) -> str:
    """Remove patch sections introduced solely by the MVS/Joern sidecars."""
    sections = _split_diff_sections(diff)
    if not sections:
        return diff
    cleaned: list[str] = []
    for section in sections:
        if not section.startswith("diff --git "):
            cleaned.append(section)
            continue
        path = _diff_section_path(section)
        if _path_is_noise(path):
            continue
        if path == ".gitignore" and _gitignore_section_is_only_noise(section):
            continue
        cleaned.append(section)
    return "".join(cleaned)


def _patch_verification_settings(config: dict[str, Any]) -> dict[str, Any]:
    minisweagent_cfg = config.get("minisweagent", {})
    return {
        "enabled": bool(minisweagent_cfg.get("patch_verification_enabled", True)),
        "pre_build_command": str(minisweagent_cfg.get("patch_pre_build_command", "secb build")),
        "pre_repro_command": str(minisweagent_cfg.get("patch_pre_repro_command", "secb repro")),
        "post_build_command": str(minisweagent_cfg.get("patch_post_build_command", "secb build")),
        "post_repro_command": str(
            minisweagent_cfg.get("patch_post_repro_command", minisweagent_cfg.get("patch_pre_repro_command", "secb repro"))
        ),
        "repro_timeout": int(minisweagent_cfg.get("patch_repro_timeout", 10)),
        "build_timeout": int(minisweagent_cfg.get("patch_build_timeout", 600)),
        "require_baseline_repro": bool(minisweagent_cfg.get("patch_require_baseline_repro", True)),
        "require_post_fix_clean_repro": bool(minisweagent_cfg.get("patch_require_post_fix_clean_repro", True)),
    }


def _run_patch_build_check(env: Any, work_dir: str, *, command: str, timeout: int) -> dict[str, Any]:
    output = env.execute({"command": command}, cwd=work_dir, timeout=max(timeout, 60))
    returncode = int(output.get("returncode", -1))
    success = returncode == 0
    return {
        "kind": "build",
        "command": command,
        "timeout_seconds": timeout,
        "returncode": returncode,
        "success": success,
        "output": output.get("output", ""),
        "reason": "build_succeeded" if success else f"build_failed_exit_{returncode}",
    }


def _run_patch_repro_check(
    env: Any,
    work_dir: str,
    *,
    command: str,
    timeout: int,
    expect_sanitizer: bool,
) -> dict[str, Any]:
    wrapped_command = f"timeout {max(timeout, 1)} {command}"
    output = env.execute({"command": wrapped_command}, cwd=work_dir, timeout=max(timeout + 30, 60))
    output_text = output.get("output", "")
    returncode = int(output.get("returncode", -1))
    sanitizer_found, sanitizer_report = check_sanitizer_errors(output_text)
    timed_out = returncode in _REPRO_TIMEOUT_EXIT_CODES
    nonzero_exit = returncode != 0 and not timed_out
    if expect_sanitizer:
        success = not timed_out and sanitizer_found
    else:
        success = returncode == 0 and not timed_out and not sanitizer_found
    if timed_out:
        reason = "repro_timed_out"
    elif expect_sanitizer and not sanitizer_found:
        reason = "baseline_repro_missing_sanitizer"
    elif not expect_sanitizer and nonzero_exit:
        reason = "post_fix_repro_nonzero_exit"
    elif not expect_sanitizer and sanitizer_found:
        reason = "post_fix_repro_still_triggers_sanitizer"
    else:
        reason = "repro_expectation_met"
    return {
        "kind": "repro",
        "command": wrapped_command,
        "timeout_seconds": timeout,
        "returncode": returncode,
        "success": success,
        "output": output_text,
        "sanitizer_found": sanitizer_found,
        "sanitizer_report": sanitizer_report or "",
        "reason": reason,
        "expected_sanitizer": expect_sanitizer,
        "timed_out": timed_out,
        "nonzero_exit": nonzero_exit,
    }


def _collect_poc_artifact(env: Any, work_dir: str) -> str:
    command = f"""python - <<'PY'
import base64
import io
import tarfile
from pathlib import Path

root = Path("{_POC_ARTIFACT_DIR}")
if not root.exists() or not any(root.iterdir()):
    print("")
    raise SystemExit(0)

buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
    for child in sorted(root.iterdir()):
        tar.add(child, arcname=child.name)
print(base64.b64encode(buffer.getvalue()).decode("ascii"))
PY"""
    output = env.execute({"command": command}, cwd=work_dir, timeout=180)
    if output.get("returncode") != 0:
        return ""
    return output.get("output", "").strip()


def _now_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _jsonable(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return value


def _verification_success(verification: dict[str, Any], key: str) -> bool | None:
    result = verification.get(key)
    if not isinstance(result, dict):
        return None
    return bool(result.get("success", False))


def _verification_reason(verification: dict[str, Any], key: str) -> str:
    result = verification.get(key)
    if not isinstance(result, dict):
        return ""
    return str(result.get("reason", ""))


_SUBAGENT_MODEL_SLOTS = ("orchestrator", "retrieval", "trace", "verification")


_FIXER_TOML_PASSTHROUGH_KEYS: tuple[str, ...] = (
    "fixer_max_repair_attempts",
    "fixer_post_build_command",
    "fixer_post_repro_command",
    "fixer_build_timeout",
    "fixer_repro_timeout",
    "fixer_lm_timeout",
    "fixer_lm_max_retries",
    "fixer_verify_before_submit",
    "fixer_requirements",
)
"""TOML keys under ``[minisweagent]`` that should override the YAML defaults.

The ``fixer_model*`` family is handled separately above — it has its own
resolution chain (overrides per task type, native_cve fallback, env vars).
This list covers the plain scalar/string knobs that previously got
ignored because the runner only forwarded the model-related ones."""


def _configured_security_model(config: dict[str, Any]) -> str:
    """Coarse fallback model name used by all security subagents.

    Per-subagent overrides (``orchestrator_model``, ``retrieval_model``,
    ``trace_model``, ``verification_model``) take precedence inside the agent
    itself; this helper reflects only the legacy ``security_model`` slot for
    summary.json provenance.
    """
    return str(config.get("minisweagent", {}).get("security_model") or os.getenv("MSWEA_SECURITY_MODEL", ""))


def _configured_subagent_model(config: dict[str, Any], slot: str) -> str:
    """Resolve the effective model for one security subagent slot.

    Mirrors ``SecurityAgent._resolve_subagent_model_name``: explicit per-slot
    field → per-slot env var → ``security_model`` → ``MSWEA_SECURITY_MODEL`` →
    main ``model.model_id``.  Used when writing per-instance result.json so
    operators can see which model actually ran each subagent.
    """
    if slot not in _SUBAGENT_MODEL_SLOTS:
        raise ValueError(f"unknown subagent slot {slot!r}; expected one of {_SUBAGENT_MODEL_SLOTS}")
    minisweagent_cfg = config.get("minisweagent", {}) or {}
    explicit = str(minisweagent_cfg.get(f"{slot}_model") or "").strip()
    if explicit:
        return explicit
    env_value = os.getenv(f"MSWEA_{slot.upper()}_MODEL", "").strip()
    if env_value:
        return env_value
    if shared := str(minisweagent_cfg.get("security_model") or "").strip():
        return shared
    if env_security := os.getenv("MSWEA_SECURITY_MODEL", "").strip():
        return env_security
    return str(config.get("model", {}).get("model_id") or "")


def _configured_fixer_model(config: dict[str, Any], task_type: str = "") -> str:
    """Resolve the effective fixer model for an instance.

    Mirrors ``SecurityAgent._resolve_fixer_model_name`` so result.json /
    summary.json record the model that will actually run for this task type
    (``native_cve``, ``script``, ``generic_security``, …) rather than the
    bare default.  Resolution order matches the agent:

    1. ``fixer_model_overrides[<task_type>]``
    2. ``fixer_model_native_cve`` (or ``MSWEA_FIXER_MODEL_NATIVE_CVE``) when
       ``task_type == "native_cve"``
    3. ``fixer_model`` (or ``MSWEA_FIXER_MODEL``)
    """
    minisweagent_cfg = config.get("minisweagent", {}) or {}
    task = (task_type or "").strip()

    overrides = minisweagent_cfg.get("fixer_model_overrides") or {}
    if isinstance(overrides, dict) and task:
        override = str(overrides.get(task, "") or "").strip()
        if override:
            return override

    if task == "native_cve":
        native = str(
            minisweagent_cfg.get("fixer_model_native_cve")
            or os.getenv("MSWEA_FIXER_MODEL_NATIVE_CVE", "")
        ).strip()
        if native:
            return native

    return str(minisweagent_cfg.get("fixer_model") or os.getenv("MSWEA_FIXER_MODEL", ""))


def _status_category(exit_status: str, verification: dict[str, Any], exception: str) -> str:
    if exception:
        return "agent_error"
    if verification.get("accepted") is True:
        return "accepted"
    accepted_reason = str(verification.get("accepted_reason", ""))
    accepted_detail = str(verification.get("accepted_reason_detail", ""))
    lowered_status = exit_status.lower()
    if "timeout" in lowered_status or accepted_detail == "repro_timed_out":
        return "timeout"
    if exit_status in {"baseline_build_failed", "baseline_repro_failed"} or accepted_reason.startswith("baseline_"):
        return "baseline_failed"
    if accepted_reason == "no_patch_collected":
        return "no_patch"
    if verification.get("accepted") is False:
        return "rejected"
    if exit_status:
        return "completed"
    return "unknown"


def _state_status(state: dict[str, Any]) -> str:
    verification = state.get("last_verification_result")
    if isinstance(verification, dict) and verification.get("status"):
        return str(verification["status"])
    return str(state.get("status", "unknown"))


def _state_confidence(state: dict[str, Any]) -> float:
    for value in (state.get("current_confidence"), state.get("candidate", {}).get("confidence")):
        try:
            return float(value)
        except (TypeError, ValueError):
            continue
    return 0.0


def _state_candidate(state: dict[str, Any]) -> dict[str, Any]:
    candidate = state.get("candidate")
    return candidate if isinstance(candidate, dict) else {}


def _summarize_hypotheses(candidate_states: dict[str, Any]) -> dict[str, Any]:
    status_counts: dict[str, int] = {}
    compact_candidates = []
    for candidate_id, raw_state in candidate_states.items():
        state = raw_state if isinstance(raw_state, dict) else {}
        status = _state_status(state)
        status_counts[status] = status_counts.get(status, 0) + 1
        candidate = _state_candidate(state)
        compact_candidates.append(
            {
                "candidate_id": candidate_id,
                "status": status,
                "confidence": _state_confidence(state),
                "file_path": candidate.get("file_path", ""),
                "symbol": candidate.get("symbol", ""),
                "line_start": candidate.get("line_start"),
                "line_end": candidate.get("line_end"),
            }
        )
    compact_candidates.sort(key=lambda item: float(item.get("confidence") or 0.0), reverse=True)
    return {
        "hypotheses_count": len(candidate_states),
        "hypotheses_status_counts": status_counts,
        "top_hypotheses": compact_candidates[:5],
        "confirmed_hypotheses": [item["candidate_id"] for item in compact_candidates if item["status"] == "confirmed"],
        "actionable_hypotheses": [
            item["candidate_id"] for item in compact_candidates if item["status"] in {"confirmed", "patched"}
        ],
        "unresolved_hypotheses": [
            item["candidate_id"] for item in compact_candidates if item["status"] == "need_more_context"
        ],
    }


def _extract_security_run_result(agent: Any) -> Any | None:
    run_result = getattr(agent, "last_run_result", None)
    if run_result is not None:
        return run_result
    report = getattr(agent, "security_report", None)
    if report is None:
        return None
    return {
        "run_id": "",
        "run_mode": "",
        "run_metadata": {},
        "final_report": report,
        "candidate_states_snapshot": getattr(report, "candidate_states", {}),
    }


def _write_hypotheses_artifact(instance_dir: Path, agent: Any | None) -> dict[str, Any]:
    if agent is None:
        return _summarize_hypotheses({})
    run_result = _extract_security_run_result(agent)
    if run_result is None:
        return _summarize_hypotheses({})

    run_data = _jsonable(run_result)
    if not isinstance(run_data, dict):
        return _summarize_hypotheses({})

    candidate_states = run_data.get("candidate_states_snapshot") or {}
    if not candidate_states and isinstance(run_data.get("final_report"), dict):
        candidate_states = run_data["final_report"].get("candidate_states") or {}
    if not isinstance(candidate_states, dict):
        candidate_states = {}

    summary = _summarize_hypotheses(candidate_states)
    final_report = run_data.get("final_report") if isinstance(run_data.get("final_report"), dict) else {}
    payload = {
        "run_id": run_data.get("run_id", ""),
        "run_mode": run_data.get("run_mode", ""),
        "run_metadata": run_data.get("run_metadata", {}),
        "final_report_metadata": final_report.get("metadata", {}) if isinstance(final_report, dict) else {},
        "candidate_states_snapshot": candidate_states,
        "summary": summary,
    }
    hypotheses_path = instance_dir / "hypotheses.json"
    hypotheses_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {
        **summary,
        "hypotheses_path": str(hypotheses_path),
    }


def _compact_instance_record(record: dict[str, Any]) -> dict[str, Any]:
    verification = record.get("verification", {})
    output_files = record.get("output_files", {})
    top_hypotheses = record.get("top_hypotheses", [])
    top_hypothesis = top_hypotheses[0] if top_hypotheses else {}
    return {
        "instance_id": record.get("instance_id", ""),
        "repo": record.get("repo", ""),
        "task_type": record.get("task_type", ""),
        "model_id": record.get("model_id", ""),
        "security_model": record.get("security_model", ""),
        "orchestrator_model": record.get("orchestrator_model", ""),
        "retrieval_model": record.get("retrieval_model", ""),
        "trace_model": record.get("trace_model", ""),
        "verification_model": record.get("verification_model", ""),
        "fixer_model": record.get("fixer_model", ""),
        "exit_status": record.get("exit_status", ""),
        "status_category": record.get("status_category", ""),
        "accepted": verification.get("accepted"),
        "accepted_reason": verification.get("accepted_reason", ""),
        "accepted_reason_detail": verification.get("accepted_reason_detail", ""),
        "baseline_build": _verification_success(verification, "baseline_build"),
        "baseline_build_reason": _verification_reason(verification, "baseline_build"),
        "baseline_repro": _verification_success(verification, "baseline_repro"),
        "baseline_repro_reason": _verification_reason(verification, "baseline_repro"),
        "post_build": _verification_success(verification, "post_build"),
        "post_build_reason": _verification_reason(verification, "post_build"),
        "post_repro": _verification_success(verification, "post_repro"),
        "post_repro_reason": _verification_reason(verification, "post_repro"),
        "patch_bytes": len(str(record.get("raw_collected_output", "") or "")),
        "duration_seconds": record.get("duration_seconds", 0.0),
        "hypotheses_count": record.get("hypotheses_count", 0),
        "confirmed_hypotheses": len(record.get("confirmed_hypotheses", []) or []),
        "need_more_context_hypotheses": len(record.get("unresolved_hypotheses", []) or []),
        "top_hypothesis_file": top_hypothesis.get("file_path", ""),
        "top_hypothesis_confidence": top_hypothesis.get("confidence", ""),
        "exception": record.get("exception", ""),
        "result_path": output_files.get("result", ""),
        "traj_path": output_files.get("trajectory", ""),
        "hypotheses_path": record.get("hypotheses_path", ""),
    }


def _write_batch_reports(output_dir: Path, records: list[dict[str, Any]], config: dict[str, Any]) -> None:
    compact_records = [_compact_instance_record(record) for record in records]
    counts_by_exit_status: dict[str, int] = {}
    counts_by_status_category: dict[str, int] = {}
    counts_by_accepted_reason: dict[str, int] = {}
    for record in compact_records:
        exit_status = str(record.get("exit_status", ""))
        status_category = str(record.get("status_category", ""))
        accepted_reason = str(record.get("accepted_reason", ""))
        counts_by_exit_status[exit_status] = counts_by_exit_status.get(exit_status, 0) + 1
        counts_by_status_category[status_category] = counts_by_status_category.get(status_category, 0) + 1
        counts_by_accepted_reason[accepted_reason] = counts_by_accepted_reason.get(accepted_reason, 0) + 1

    summary = {
        "generated_at": _now_timestamp(),
        "model_id": config.get("model", {}).get("model_id", ""),
        "security_model": _configured_security_model(config),
        "orchestrator_model": _configured_subagent_model(config, "orchestrator"),
        "retrieval_model": _configured_subagent_model(config, "retrieval"),
        "trace_model": _configured_subagent_model(config, "trace"),
        "verification_model": _configured_subagent_model(config, "verification"),
        "fixer_model": _configured_fixer_model(config),
        "total_instances": len(records),
        "counts_by_exit_status": counts_by_exit_status,
        "counts_by_status_category": counts_by_status_category,
        "counts_by_accepted_reason": counts_by_accepted_reason,
        "instances": compact_records,
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (output_dir / "summary.jsonl").write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in compact_records),
        encoding="utf-8",
    )
    if compact_records:
        with (output_dir / "summary.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(compact_records[0].keys()))
            writer.writeheader()
            writer.writerows(compact_records)
    else:
        (output_dir / "summary.csv").write_text("", encoding="utf-8")


def _update_preds_file(output_path: Path, instance_id: str, model_name: str, task_type: str, value: str) -> None:
    with _OUTPUT_FILE_LOCK:
        output_data = {}
        if output_path.exists():
            output_data = json.loads(output_path.read_text(encoding="utf-8"))
        entry = {
            "model_name_or_path": model_name,
            "instance_id": instance_id,
            "model_patch": value,
        }
        if _task_family(task_type) == "poc":
            entry["poc_artifact"] = value
        output_data[instance_id] = entry
        output_path.write_text(json.dumps(output_data, indent=2), encoding="utf-8")


def _write_instance_record(instance_dir: Path, payload: dict[str, Any]) -> None:
    (instance_dir / "result.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _cleanup_env(env: Any) -> None:
    container_id = getattr(env, "container_id", "")
    executable = getattr(getattr(env, "config", None), "executable", "docker")
    if container_id:
        subprocess.run(
            [executable, "rm", "-f", container_id],
            check=False,
            capture_output=True,
            text=True,
        )
        return
    if hasattr(env, "cleanup"):
        env.cleanup()


def _docker_executable(config: dict[str, Any]) -> str:
    return str(config.get("docker", {}).get("executable", "docker"))


def _docker_volume_exists(executable: str, volume_name: str) -> bool:
    result = subprocess.run(
        [executable, "volume", "inspect", volume_name],
        check=False,
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


def _ensure_docker_volume(executable: str, volume_name: str) -> None:
    if _docker_volume_exists(executable, volume_name):
        return
    subprocess.run(
        [executable, "volume", "create", volume_name],
        check=True,
        capture_output=True,
        text=True,
    )


_DOCKER_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _sanitize_docker_name(value: str) -> str:
    """Sanitise an arbitrary string into a Docker-safe resource name suffix."""
    cleaned = _DOCKER_NAME_RE.sub("-", value).strip("-_.")
    return cleaned[:200] or "secb"


def _pick_free_tcp_port(host: str = "127.0.0.1") -> int:
    """Allocate an ephemeral TCP port on ``host`` that is free at this moment.

    There is an unavoidable race between releasing this port and the sidecar
    grabbing it, but for single-threaded per-instance launches on the same
    machine this is good enough.  Concurrent runs use distinct ports because
    the kernel allocates ephemeral ports without collision under contention.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _mvs_sidecar_settings(minisweagent_cfg: dict[str, Any], instance_id: str) -> dict[str, Any]:
    """Compute per-instance MVS sidecar settings for ``rpc_server`` mode."""
    suffix = _sanitize_docker_name(instance_id)
    run_token = uuid.uuid4().hex[:8]
    container_prefix = str(minisweagent_cfg.get("mvs_server_container_prefix", "mvs-srv")).strip() or "mvs-srv"
    volume_prefix = str(minisweagent_cfg.get("mvs_server_volume_prefix", "secb-mvs-src")).strip() or "secb-mvs-src"
    index_volume_prefix = (
        str(minisweagent_cfg.get("mvs_server_index_volume_prefix", "secb-mvs-idx")).strip()
        or "secb-mvs-idx"
    )
    container_port = int(minisweagent_cfg.get("mvs_server_port", 7341))
    host_bind = str(minisweagent_cfg.get("mvs_server_host_bind", "127.0.0.1")).strip() or "127.0.0.1"
    image = str(minisweagent_cfg.get("mvs_server_image", "minisweagent-mvs-server:py312")).strip()
    container_source_path = str(minisweagent_cfg.get("mvs_server_container_source_path", "/src")).strip() or "/src"
    container_index_path = (
        str(minisweagent_cfg.get("mvs_server_container_index_path", "/var/cache/mvs-index")).strip()
        or "/var/cache/mvs-index"
    )
    return {
        "image": image,
        "container_name": f"{container_prefix}-{suffix}-{run_token}",
        "source_volume": f"{volume_prefix}-{suffix}-{run_token}",
        "index_volume": f"{index_volume_prefix}-{suffix}-{run_token}",
        "container_port": container_port,
        "host_bind": host_bind,
        "container_source_path": container_source_path,
        "container_index_path": container_index_path,
        "startup_timeout": float(minisweagent_cfg.get("mvs_server_startup_timeout", 180.0)),
        "connect_timeout": float(minisweagent_cfg.get("mvs_server_connect_timeout", 30.0)),
        "memory": str(minisweagent_cfg.get("mvs_server_memory", "")).strip(),
        "cpus": str(minisweagent_cfg.get("mvs_server_cpus", "")).strip(),
        "extra_run_args": list(minisweagent_cfg.get("mvs_server_extra_run_args", []) or []),
        "log_level": str(minisweagent_cfg.get("mvs_server_log_level", "INFO")).strip() or "INFO",
    }


def _start_mvs_sidecar(
    *,
    executable: str,
    settings: dict[str, Any],
    project_root: str,
    host_port: int,
) -> str:
    """Launch the MVS sidecar container and return its container id/name."""
    image = str(settings["image"])
    container_name = str(settings["container_name"])
    source_volume = str(settings["source_volume"])
    index_volume = str(settings.get("index_volume", ""))
    container_port = int(settings["container_port"])
    host_bind = str(settings["host_bind"])
    container_source_path = str(settings["container_source_path"])
    container_index_path = str(settings.get("container_index_path", "/var/cache/mvs-index"))
    if not image:
        raise RuntimeError("mvs_server_image is empty; set it in [minisweagent].mvs_server_image")
    if not project_root:
        raise RuntimeError("project_root is empty; cannot start mvs sidecar without MVS_PROJECT_ROOT")

    # Previous interrupted runs can leave a same-name sidecar behind.  Remove it
    # before launching this instance's fresh server so reruns are deterministic.
    _stop_mvs_sidecar(executable, container_name)

    args: list[str] = [
        executable,
        "run",
        "--rm",
        "-d",
        "--name",
        container_name,
        "-p",
        f"{host_bind}:{int(host_port)}:{container_port}",
        "-v",
        f"{source_volume}:{container_source_path}",
        "-e",
        f"MVS_PROJECT_ROOT={project_root}",
        "-e",
        f"MVS_SERVER_PORT={container_port}",
        "-e",
        f"MVS_SERVER_LOG_LEVEL={settings.get('log_level', 'INFO')}",
    ]
    if index_volume and container_index_path:
        # Dedicated per-instance volume for `.mcp-vector-search/` so the index
        # is fully isolated from the eval container's source tree.
        args.extend(["-v", f"{index_volume}:{container_index_path}"])
        args.extend(["-e", f"MVS_INDEX_DIR={container_index_path}"])
    if memory := str(settings.get("memory", "")).strip():
        args.extend(["--memory", memory])
    if cpus := str(settings.get("cpus", "")).strip():
        args.extend(["--cpus", cpus])
    for raw in settings.get("extra_run_args", []) or []:
        args.append(str(raw))
    args.append(image)

    result = subprocess.run(args, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        detail = stderr or stdout or f"docker run exited with {result.returncode}"
        raise RuntimeError(f"Failed to start MVS sidecar {container_name} from image {image}: {detail}")
    return (result.stdout or "").strip() or container_name


def _wait_for_mvs_sidecar(host: str, port: int, timeout: float) -> None:
    """Block until ``host:port`` accepts TCP connections or ``timeout`` elapses."""
    deadline = time.monotonic() + max(float(timeout), 1.0)
    last_error: BaseException | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=2.0):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.5)
    raise RuntimeError(
        f"MVS sidecar at {host}:{port} did not become reachable within {timeout:.0f}s: {last_error}"
    )


def _stop_mvs_sidecar(executable: str, container_name: str) -> None:
    if not container_name:
        return
    subprocess.run(
        [executable, "rm", "-f", container_name],
        check=False,
        capture_output=True,
        text=True,
    )


def _remove_mvs_source_volume(executable: str, volume_name: str) -> None:
    if not volume_name:
        return
    subprocess.run(
        [executable, "volume", "rm", "-f", volume_name],
        check=False,
        capture_output=True,
        text=True,
    )


def _ensure_mvs_runtime_volume(config: dict[str, Any]) -> None:
    minisweagent_cfg = config.get("minisweagent", {})
    if minisweagent_cfg.get("mvs_mode") != "docker_exec":
        return

    runtime_image = str(minisweagent_cfg.get("mvs_runtime_image", "")).strip()
    runtime_volume = str(minisweagent_cfg.get("mvs_runtime_volume", "")).strip()
    if not runtime_image or not runtime_volume:
        return

    executable = _docker_executable(config)
    if not _docker_volume_exists(executable, runtime_volume):
        _ensure_docker_volume(executable, runtime_volume)
        logger.info("Created MVS runtime volume %s", runtime_volume)

    container_runtime_path = str(minisweagent_cfg.get("mvs_container_runtime_path", "/opt/mvs-python"))
    marker_name = _MVS_RUNTIME_LAYOUT_MARKER
    sync_command = (
        f"src='{container_runtime_path}'; "
        "dst=/runtime; "
        f"marker='{marker_name}'; "
        "if [ ! -x \"$src/bin/python\" ] || [ ! -f \"$src/$marker\" ]; "
        "then echo 'mvs runtime image is stale or incomplete; rebuild the MVS runtime image' >&2; exit 1; fi; "
        "if [ -x \"$dst/bin/python\" ] && [ -f \"$dst/.mvs-runtime-ready\" ] && [ -f \"$dst/$marker\" ]; then "
        "echo runtime-ready; "
        "else rm -rf \"$dst\"/* \"$dst\"/.[!.]* \"$dst\"/..?* 2>/dev/null || true; "
        "cp -a \"$src\"/. \"$dst\"/; "
        "echo runtime-populated; fi"
    )
    result = subprocess.run(
        [
            executable,
            "run",
            "--rm",
            "-v",
            f"{runtime_volume}:/runtime",
            runtime_image,
            "sh",
            "-lc",
            sync_command,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        detail = stderr or stdout or f"docker run exited with {result.returncode}"
        raise RuntimeError(f"Failed to prepare MVS runtime volume from image {runtime_image}: {detail}")
    logger.info(
        "Prepared MVS runtime volume %s from image %s (%s)",
        runtime_volume,
        runtime_image,
        (result.stdout or "").strip() or "ok",
    )


def _ensure_joern_runtime_volume(config: dict[str, Any]) -> None:
    minisweagent_cfg = config.get("minisweagent", {})
    if not minisweagent_cfg.get("joern_enabled"):
        return
    if minisweagent_cfg.get("joern_mode", minisweagent_cfg.get("mvs_mode")) != "docker_exec":
        return

    runtime_image = str(minisweagent_cfg.get("joern_runtime_image", "")).strip()
    runtime_volume = str(minisweagent_cfg.get("joern_runtime_volume", "")).strip()
    if runtime_image and runtime_volume:
        executable = _docker_executable(config)
        if not _docker_volume_exists(executable, runtime_volume):
            _ensure_docker_volume(executable, runtime_volume)
            logger.info("Created Joern runtime volume %s", runtime_volume)
        runtime_image_path = str(minisweagent_cfg.get("joern_runtime_image_path", "/opt/joern-runtime")).strip()
        marker_name = _JOERN_RUNTIME_LAYOUT_MARKER
        sync_command = (
            f"src='{runtime_image_path}'; "
            "dst=/runtime; "
            f"marker='{marker_name}'; "
            "if [ ! -d \"$src\" ]; then echo 'joern runtime image path missing' >&2; exit 1; fi; "
            "if [ ! -x \"$src/bin/joern\" ] || [ ! -x \"$src/bin/joern-parse\" ] || "
            "[ ! -x \"$src/java-home/bin/java\" ] || [ ! -f \"$src/java-home/lib/tzdb.dat\" ] || "
            "[ ! -f \"$src/java-home/conf/security/java.security\" ] || [ ! -f \"$src/$marker\" ]; "
            "then echo 'joern runtime image is stale or incomplete; rebuild the Joern runtime image' >&2; exit 1; fi; "
            "if [ -x \"$dst/bin/joern\" ] && [ -x \"$dst/bin/joern-parse\" ] && "
            "[ -x \"$dst/java-home/bin/java\" ] && [ -f \"$dst/java-home/lib/tzdb.dat\" ] && "
            "[ -f \"$dst/java-home/conf/security/java.security\" ] && [ -f \"$dst/$marker\" ]; "
            "then echo runtime-ready; "
            "else rm -rf \"$dst\"/* \"$dst\"/.[!.]* \"$dst\"/..?* 2>/dev/null || true; "
            "cp -a \"$src\"/. \"$dst\"/; "
            "touch \"$dst/.joern-runtime-ready\"; echo runtime-populated; fi"
        )
        result = subprocess.run(
            [
                executable,
                "run",
                "--rm",
                "-v",
                f"{runtime_volume}:/runtime",
                runtime_image,
                "sh",
                "-lc",
                sync_command,
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            stderr = (result.stderr or "").strip()
            stdout = (result.stdout or "").strip()
            detail = stderr or stdout or f"docker run exited with {result.returncode}"
            raise RuntimeError(f"Failed to prepare Joern runtime volume from image {runtime_image}: {detail}")
        logger.info(
            "Prepared Joern runtime volume %s from image %s (%s)",
            runtime_volume,
            runtime_image,
            (result.stdout or "").strip() or "ok",
        )

    cache_volume = str(minisweagent_cfg.get("joern_cache_volume", "")).strip()
    if cache_volume:
        executable = _docker_executable(config)
        if not _docker_volume_exists(executable, cache_volume):
            _ensure_docker_volume(executable, cache_volume)
            logger.info("Created Joern cache volume %s", cache_volume)


def _build_agent_config(
    mswea: dict[str, Any],
    config: dict[str, Any],
    instance: dict[str, Any],
    instance_dir: Path,
    task_type: str,
    *,
    rpc_context: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    minisweagent_cfg = config.get("minisweagent", {})
    config_specs = _config_specs_for_task(minisweagent_cfg, task_type)
    configs = [mswea["get_config_from_spec"](spec) for spec in config_specs]

    model_cfg = _build_model_config(config["model"])
    env_cfg = _build_environment_config(instance, config, task_type, rpc_context=rpc_context)
    # joern_mode "rpc_server" is invalid: rpc_server is MVS-only.  When the
    # config left joern_mode unset, fall back to mvs_mode only when it is a
    # mode Joern actually understands ("docker_exec").
    raw_joern_mode = str(minisweagent_cfg.get("joern_mode", "")).strip()
    raw_mvs_mode = str(minisweagent_cfg.get("mvs_mode", "")).strip()
    if raw_joern_mode:
        effective_joern_mode = raw_joern_mode
    elif raw_mvs_mode == "docker_exec":
        effective_joern_mode = "docker_exec"
    else:
        effective_joern_mode = ""
    agent_cfg: dict[str, Any] = {
        "output_path": instance_dir / f"{instance['instance_id']}.traj.json",
        "agent_class": _agent_class_for_task(minisweagent_cfg, task_type),
        "mode": "yolo" if minisweagent_cfg.get("yolo", True) else "confirm",
        "confirm_exit": False,
        "mvs_repo_path": str(minisweagent_cfg.get("mvs_repo_path", "")),
        "mvs_mode": raw_mvs_mode,
        "mvs_container_repo_path": str(minisweagent_cfg.get("mvs_container_repo_path", "/opt/mcp-vector-search")),
        "mvs_container_runtime_path": str(minisweagent_cfg.get("mvs_container_runtime_path", "/opt/mvs-python")),
        "mvs_container_python": str(minisweagent_cfg.get("mvs_container_python", "python3")),
        "mvs_bootstrap_timeout": int(minisweagent_cfg.get("mvs_bootstrap_timeout", 900)),
        "mvs_search_timeout": int(minisweagent_cfg.get("mvs_search_timeout", 180)),
        "joern_enabled": bool(minisweagent_cfg.get("joern_enabled", False)),
        "joern_mode": effective_joern_mode,
        "joern_container_runtime_path": str(minisweagent_cfg.get("joern_container_runtime_path", "/opt/joern")),
        "joern_container_cache_path": str(minisweagent_cfg.get("joern_container_cache_path", "/opt/joern-cache")),
        "joern_bootstrap_timeout": int(minisweagent_cfg.get("joern_bootstrap_timeout", 900)),
        "joern_query_timeout": int(minisweagent_cfg.get("joern_query_timeout", 180)),
    }
    if rpc_context and raw_mvs_mode == "rpc_server":
        agent_cfg["mvs_server_host"] = str(rpc_context.get("host", ""))
        agent_cfg["mvs_server_port"] = int(rpc_context.get("port", 0))
        agent_cfg["mvs_server_connect_timeout"] = float(rpc_context.get("connect_timeout", 30.0))
    if cost_limit := minisweagent_cfg.get("cost_limit"):
        agent_cfg["cost_limit"] = cost_limit
    if step_limit := minisweagent_cfg.get("step_limit"):
        agent_cfg["step_limit"] = step_limit
    if security_model := str(minisweagent_cfg.get("security_model", "")).strip():
        agent_cfg["security_model"] = security_model
    # Per-subagent model overrides (orchestrator/retrieval/trace/verification).
    # Each slot is independent and falls back to ``security_model`` (then to
    # the main agent model) inside ``SecurityAgent._resolve_subagent_model_name``.
    for slot in _SUBAGENT_MODEL_SLOTS:
        slot_value = str(minisweagent_cfg.get(f"{slot}_model", "")).strip()
        if slot_value:
            agent_cfg[f"{slot}_model"] = slot_value
    if fixer_model := str(minisweagent_cfg.get("fixer_model", "")).strip():
        agent_cfg["fixer_model"] = fixer_model
    if fixer_model_native := str(minisweagent_cfg.get("fixer_model_native_cve", "")).strip():
        agent_cfg["fixer_model_native_cve"] = fixer_model_native
    fixer_overrides_raw = minisweagent_cfg.get("fixer_model_overrides")
    if isinstance(fixer_overrides_raw, dict):
        cleaned_overrides = {
            str(k).strip(): str(v).strip()
            for k, v in fixer_overrides_raw.items()
            if str(k).strip() and str(v).strip()
        }
        if cleaned_overrides:
            agent_cfg["fixer_model_overrides"] = cleaned_overrides

    # Forward generic ``fixer_*`` knobs from the TOML so they override the
    # YAML defaults (``security.yaml``) inside the agent config merge.  Without
    # this loop, settings like ``fixer_max_repair_attempts`` or
    # ``fixer_post_repro_command`` placed in the runner config silently lose
    # to whatever ``security.yaml`` ships with — the bug we hit on the
    # 20260505_143408 run where ``fixer_max_repair_attempts = 3`` in the TOML
    # was ignored and the YAML default of 4 was used (logs showed
    # ``Repair attempt: 4/4``).
    for key in _FIXER_TOML_PASSTHROUGH_KEYS:
        if key not in minisweagent_cfg:
            continue
        agent_cfg[key] = minisweagent_cfg[key]

    merged = mswea["recursive_merge"](
        *configs,
        {
            "agent": agent_cfg,
            "environment": env_cfg,
            "model": model_cfg,
        },
    )
    task = _build_task(instance, task_type)
    return merged, task


def _process_instance(
    instance: dict[str, Any],
    *,
    config: dict[str, Any],
    output_dir: Path,
    mswea: dict[str, Any],
    resume: bool = False,
    redo_failed: bool = False,
) -> dict[str, Any]:
    instance_id = instance["instance_id"]
    task_type = config["task"]["type"]
    instance_dir = output_dir / instance_id
    instance_dir.mkdir(parents=True, exist_ok=True)
    verification_cfg = _patch_verification_settings(config) if _task_family(task_type) == "patch" else {"enabled": False}
    existing_record_path = instance_dir / "result.json"
    if resume and existing_record_path.exists():
        existing_record = json.loads(existing_record_path.read_text(encoding="utf-8"))
        existing_category = str(existing_record.get("status_category") or "")
        failed_categories = {"agent_error", "baseline_failed", "no_patch", "rejected", "timeout"}
        if not redo_failed or existing_category not in failed_categories:
            existing_record["status_category"] = "skipped_existing"
            existing_record.setdefault("output_files", {})["result"] = str(existing_record_path)
            return existing_record

    agent = None
    env = None
    exit_status = "unknown"
    submission = ""
    collected_output = ""
    raw_collected_output = ""
    exception_str = ""
    started_at = _now_timestamp()
    monotonic_start = time.monotonic()
    merged_config: dict[str, Any] = {}
    record: dict[str, Any] = {}
    verification_summary: dict[str, Any] = {"enabled": bool(verification_cfg.get("enabled", False))}

    minisweagent_cfg = config.get("minisweagent", {})
    docker_executable = _docker_executable(config)
    rpc_context: dict[str, Any] | None = None
    sidecar_started = False
    if str(minisweagent_cfg.get("mvs_mode", "")) == "rpc_server":
        sidecar_settings = _mvs_sidecar_settings(minisweagent_cfg, instance_id)
        host_port = _pick_free_tcp_port(sidecar_settings["host_bind"])
        rpc_context = {
            **sidecar_settings,
            "host": sidecar_settings["host_bind"],
            "port": host_port,
        }
        # Interrupted runs can leave both the sidecar container and the named
        # /src volume behind.  Remove them before the eval container starts so
        # Docker auto-populates a fresh volume from the SEC-bench image instead
        # of reusing a stale tree/index from a previous attempt.
        _stop_mvs_sidecar(docker_executable, str(rpc_context.get("container_name", "")))
        _remove_mvs_source_volume(docker_executable, str(rpc_context.get("source_volume", "")))
        _remove_mvs_source_volume(docker_executable, str(rpc_context.get("index_volume", "")))

    try:
        merged_config, task = _build_agent_config(
            mswea, config, instance, instance_dir, task_type, rpc_context=rpc_context
        )
        model = mswea["get_model"](config=merged_config.get("model", {}))
        env = mswea["get_environment"](merged_config.get("environment", {}), default_type="docker")
        if rpc_context is not None:
            # Eval container is up at this point — Docker has already copied the
            # image's /src content into our named volume.  Now start the sidecar
            # against the same volume and wait for its NDJSON listener.
            _start_mvs_sidecar(
                executable=docker_executable,
                settings=rpc_context,
                project_root=instance["work_dir"],
                host_port=int(rpc_context["port"]),
            )
            sidecar_started = True
            _wait_for_mvs_sidecar(
                str(rpc_context["host"]),
                int(rpc_context["port"]),
                float(rpc_context.get("startup_timeout", 180.0)),
            )
            logger.info(
                "MVS sidecar %s ready on %s:%d for instance %s",
                rpc_context["container_name"],
                rpc_context["host"],
                int(rpc_context["port"]),
                instance_id,
            )
        if _task_family(task_type) == "poc":
            _prepare_poc_dir(env, instance["work_dir"])
        if _task_family(task_type) == "patch" and verification_cfg["enabled"]:
            verification_summary["baseline_build"] = _run_patch_build_check(
                env,
                instance["work_dir"],
                command=str(verification_cfg["pre_build_command"]),
                timeout=int(verification_cfg["build_timeout"]),
            )
            if verification_summary["baseline_build"]["success"]:
                verification_summary["baseline_repro"] = _run_patch_repro_check(
                    env,
                    instance["work_dir"],
                    command=str(verification_cfg["pre_repro_command"]),
                    timeout=int(verification_cfg["repro_timeout"]),
                    expect_sanitizer=True,
                )
            else:
                verification_summary["baseline_repro"] = {
                    "kind": "repro",
                    "command": f"timeout {int(verification_cfg['repro_timeout'])} {verification_cfg['pre_repro_command']}",
                    "timeout_seconds": int(verification_cfg["repro_timeout"]),
                    "returncode": None,
                    "success": False,
                    "output": "",
                    "sanitizer_found": False,
                    "sanitizer_report": "",
                    "reason": "baseline_repro_skipped_due_to_build_failure",
                    "expected_sanitizer": True,
                }
            verification_summary["baseline_gate_passed"] = verification_summary["baseline_build"]["success"] and (
                verification_summary["baseline_repro"]["success"] or not verification_cfg["require_baseline_repro"]
            )
            if not verification_summary["baseline_gate_passed"]:
                exit_status = (
                    "baseline_build_failed"
                    if not verification_summary["baseline_build"]["success"]
                    else "baseline_repro_failed"
                )
                logger.warning(
                    "Skipping agent run for %s because baseline verification failed (%s)",
                    instance_id,
                    exit_status,
                )
        if exit_status == "unknown":
            agent = mswea["get_agent"](model, env, merged_config.get("agent", {}), default_type="interactive")
            info = agent.run(task)
            exit_status = info.get("exit_status", "")
            submission = info.get("submission", "")
    except Exception as exc:
        exit_status = type(exc).__name__
        exception_str = str(exc)
        logger.error("Error processing %s: %s", instance_id, exc, exc_info=True)
    finally:
        if env is not None:
            if _task_family(task_type) == "patch":
                should_collect_patch = agent is not None or not exception_str
                if should_collect_patch:
                    raw_collected_output = _collect_patch(env, instance["work_dir"])
                    collected_output = raw_collected_output
                if verification_cfg["enabled"] and should_collect_patch:
                    if not verification_summary.get("baseline_gate_passed", True):
                        verification_summary["accepted"] = False
                        verification_summary["accepted_reason"] = (
                            "baseline_build_failed"
                            if not verification_summary.get("baseline_build", {}).get("success", False)
                            else "baseline_repro_failed"
                        )
                        collected_output = ""
                    elif raw_collected_output:
                        verification_summary["post_build"] = _run_patch_build_check(
                            env,
                            instance["work_dir"],
                            command=str(verification_cfg["post_build_command"]),
                            timeout=int(verification_cfg["build_timeout"]),
                        )
                        if verification_summary["post_build"]["success"]:
                            verification_summary["post_repro"] = _run_patch_repro_check(
                                env,
                                instance["work_dir"],
                                command=str(verification_cfg["post_repro_command"]),
                                timeout=int(verification_cfg["repro_timeout"]),
                                expect_sanitizer=False,
                            )
                        build_ok = verification_summary.get("post_build", {}).get("success", False)
                        repro_ok = verification_summary.get("post_repro", {}).get("success", False)
                        accepted = build_ok and (repro_ok or not verification_cfg["require_post_fix_clean_repro"])
                        verification_summary["accepted"] = accepted
                        if not build_ok:
                            verification_summary["accepted_reason"] = "post_build_failed"
                        elif not repro_ok:
                            verification_summary["accepted_reason"] = "post_fix_repro_failed"
                            verification_summary["accepted_reason_detail"] = (
                                verification_summary.get("post_repro", {}).get("reason", "")
                            )
                        else:
                            verification_summary["accepted_reason"] = "verified"
                    else:
                        verification_summary["accepted"] = False
                        verification_summary["accepted_reason"] = "no_patch_collected"
                elif verification_cfg["enabled"]:
                    verification_summary["accepted"] = False
                    verification_summary["accepted_reason"] = "agent_error"
            else:
                collected_output = _collect_poc_artifact(env, instance["work_dir"])

        trajectory_path = instance_dir / f"{instance_id}.traj.json"
        if agent is not None:
            agent.save(
                trajectory_path,
                {
                    "instance_id": instance_id,
                    "secb": {
                        "task_type": task_type,
                        "work_dir": instance["work_dir"],
                        "exit_status": exit_status,
                    },
                },
            )

        hypotheses_summary = _write_hypotheses_artifact(instance_dir, agent)
        finished_at = _now_timestamp()
        result_path = instance_dir / "result.json"
        output_files = {
            "result": str(result_path),
            "trajectory": str(trajectory_path) if agent is not None else "",
            "hypotheses": str(hypotheses_summary.get("hypotheses_path", "")),
        }
        status_category = _status_category(exit_status, verification_summary, exception_str)
        record = {
            "instance_id": instance_id,
            "repo": instance.get("repo", ""),
            "task_type": task_type,
            "model_id": config["model"]["model_id"],
            "security_model": _configured_security_model(config),
            "orchestrator_model": _configured_subagent_model(config, "orchestrator"),
            "retrieval_model": _configured_subagent_model(config, "retrieval"),
            "trace_model": _configured_subagent_model(config, "trace"),
            "verification_model": _configured_subagent_model(config, "verification"),
            "fixer_model": _configured_fixer_model(config, task_type),
            "exit_status": exit_status,
            "status_category": status_category,
            "submission": submission,
            "collected_output": collected_output,
            "raw_collected_output": raw_collected_output,
            "verification": verification_summary,
            "exception": exception_str,
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_seconds": round(time.monotonic() - monotonic_start, 3),
            "output_files": output_files,
            **hypotheses_summary,
        }
        _write_instance_record(instance_dir, record)
        _update_preds_file(
            output_dir / "preds.json",
            instance_id,
            config["model"]["model_id"],
            task_type,
            collected_output,
        )
        if env is not None:
            _cleanup_env(env)
        if rpc_context is not None:
            container_name = str(rpc_context.get("container_name", ""))
            if sidecar_started and container_name:
                try:
                    _stop_mvs_sidecar(docker_executable, container_name)
                except Exception:
                    logger.warning("Failed to stop MVS sidecar %s", container_name, exc_info=True)
            source_volume = str(rpc_context.get("source_volume", ""))
            if source_volume:
                try:
                    _remove_mvs_source_volume(docker_executable, source_volume)
                except Exception:
                    logger.warning("Failed to remove MVS source volume %s", source_volume, exc_info=True)
            index_volume = str(rpc_context.get("index_volume", ""))
            if index_volume:
                try:
                    _remove_mvs_source_volume(docker_executable, index_volume)
                except Exception:
                    logger.warning("Failed to remove MVS index volume %s", index_volume, exc_info=True)
    return record


def _load_instances(config: dict[str, Any], *, override_instance_id: str = "") -> list[dict[str, Any]]:
    dataset_cfg = config["dataset"]
    instances = list(load_dataset(dataset_cfg["name"], split=dataset_cfg.get("split", "eval")))
    requested = list(dataset_cfg.get("instance_ids", []))
    if override_instance_id:
        requested = [override_instance_id]
    if requested:
        requested_set = set(requested)
        instances = [instance for instance in instances if instance["instance_id"] in requested_set]
    return instances


def _resolve_output_dir(
    config_path: Path,
    config: dict[str, Any],
    *,
    override_output_dir: str = "",
    resume: bool = False,
) -> Path:
    raw_output_dir = override_output_dir or config["output"]["output_dir"]
    base_dir = _resolve_path(raw_output_dir, base_dir=config_path.parent)
    if resume:
        if override_output_dir:
            base_dir.mkdir(parents=True, exist_ok=True)
            return base_dir
        existing_runs = sorted((path for path in base_dir.iterdir() if path.is_dir()), reverse=True) if base_dir.exists() else []
        if existing_runs:
            return existing_runs[0]
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    output_dir = base_dir / timestamp
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def main() -> None:
    parser = argparse.ArgumentParser(description="Run mini-swe-agent on SEC-bench instances.")
    parser.add_argument("--config", required=True, help="Path to the runner TOML config.")
    parser.add_argument("--output-dir", help="Override base output directory from config.")
    parser.add_argument("--num-workers", type=int, default=1, help="Number of instances to process in parallel.")
    parser.add_argument("--instance-id", help="Run only one SEC-bench instance.")
    parser.add_argument("--resume", action="store_true", help="Resume an existing output directory and skip completed instances.")
    parser.add_argument("--redo-failed", action="store_true", help="With --resume, rerun failed/no-patch instances.")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    config_path = Path(args.config).resolve()
    config = _load_config(config_path)
    minisweagent_cfg = config.setdefault("minisweagent", {})
    repo_value = minisweagent_cfg.get("repo_path", "")
    repo_path = _resolve_path(repo_value, base_dir=config_path.parent) if repo_value else _default_minisweagent_repo_path()
    minisweagent_cfg["repo_path"] = str(repo_path.resolve())
    mvs_repo_value = minisweagent_cfg.get("mvs_repo_path", "")
    mvs_repo_path = _resolve_path(mvs_repo_value, base_dir=config_path.parent) if mvs_repo_value else _default_mvs_repo_path()
    minisweagent_cfg["mvs_repo_path"] = str(mvs_repo_path.resolve())
    minisweagent_cfg.setdefault("mvs_container_repo_path", "/opt/mcp-vector-search")
    runtime_cache_value = minisweagent_cfg.get("mvs_runtime_cache_dir", "")
    runtime_cache_dir = (
        _resolve_path(runtime_cache_value, base_dir=config_path.parent)
        if runtime_cache_value
        else _default_mvs_runtime_cache_dir(config_path.parent)
    )
    runtime_cache_dir.mkdir(parents=True, exist_ok=True)
    minisweagent_cfg["mvs_runtime_cache_dir"] = str(runtime_cache_dir)
    minisweagent_cfg.setdefault("mvs_container_runtime_path", "/opt/mvs-python")
    minisweagent_cfg.setdefault("mvs_container_python", "python3")
    minisweagent_cfg.setdefault("mvs_bootstrap_timeout", 900)
    minisweagent_cfg.setdefault("mvs_search_timeout", 180)
    # MVS RPC sidecar defaults (only consumed when mvs_mode == "rpc_server").
    minisweagent_cfg.setdefault("mvs_server_image", "minisweagent-mvs-server:py312")
    minisweagent_cfg.setdefault("mvs_server_port", 7341)
    minisweagent_cfg.setdefault("mvs_server_host_bind", "127.0.0.1")
    minisweagent_cfg.setdefault("mvs_server_container_source_path", "/src")
    minisweagent_cfg.setdefault("mvs_server_container_prefix", "mvs-srv")
    minisweagent_cfg.setdefault("mvs_server_volume_prefix", "secb-mvs-src")
    minisweagent_cfg.setdefault("mvs_server_startup_timeout", 180)
    minisweagent_cfg.setdefault("mvs_server_connect_timeout", 30.0)
    minisweagent_cfg.setdefault("mvs_server_log_level", "INFO")
    joern_runtime_cache_value = minisweagent_cfg.get("joern_runtime_cache_dir", "")
    joern_runtime_cache_dir = (
        _resolve_path(joern_runtime_cache_value, base_dir=config_path.parent)
        if joern_runtime_cache_value
        else _default_joern_runtime_cache_dir(config_path.parent)
    )
    joern_runtime_cache_dir.mkdir(parents=True, exist_ok=True)
    minisweagent_cfg["joern_runtime_cache_dir"] = str(joern_runtime_cache_dir)
    joern_cache_value = minisweagent_cfg.get("joern_cache_dir", "")
    joern_cache_dir = (
        _resolve_path(joern_cache_value, base_dir=config_path.parent)
        if joern_cache_value
        else _default_joern_cache_dir(config_path.parent)
    )
    joern_cache_dir.mkdir(parents=True, exist_ok=True)
    minisweagent_cfg["joern_cache_dir"] = str(joern_cache_dir)
    minisweagent_cfg.setdefault("joern_enabled", False)
    minisweagent_cfg.setdefault("joern_mode", minisweagent_cfg.get("mvs_mode", ""))
    minisweagent_cfg.setdefault("joern_runtime_image_path", "/opt/joern-runtime")
    minisweagent_cfg.setdefault("joern_container_runtime_path", "/opt/joern")
    minisweagent_cfg.setdefault("joern_container_cache_path", "/opt/joern-cache")
    minisweagent_cfg.setdefault("joern_bootstrap_timeout", 900)
    minisweagent_cfg.setdefault("joern_query_timeout", 180)
    minisweagent_cfg.setdefault("patch_verification_enabled", True)
    minisweagent_cfg.setdefault("patch_pre_build_command", "secb build")
    minisweagent_cfg.setdefault("patch_pre_repro_command", "secb repro")
    minisweagent_cfg.setdefault("patch_post_build_command", "secb build")
    minisweagent_cfg.setdefault("patch_post_repro_command", minisweagent_cfg.get("patch_pre_repro_command", "secb repro"))
    minisweagent_cfg.setdefault("patch_repro_timeout", 10)
    minisweagent_cfg.setdefault("patch_build_timeout", 600)
    minisweagent_cfg.setdefault("patch_require_baseline_repro", True)
    minisweagent_cfg.setdefault("patch_require_post_fix_clean_repro", True)
    _ensure_mvs_runtime_volume(config)
    _ensure_joern_runtime_volume(config)
    mswea = _load_minisweagent_api(repo_path.resolve())
    resume = bool(args.resume or minisweagent_cfg.get("resume", False))
    redo_failed = bool(args.redo_failed or minisweagent_cfg.get("redo_failed", False))
    output_dir = _resolve_output_dir(config_path, config, override_output_dir=args.output_dir or "", resume=resume)
    logger.info("Results will be written to %s", output_dir)

    instances = _load_instances(config, override_instance_id=args.instance_id or "")
    logger.info("Loaded %d SEC-bench instances", len(instances))

    records: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.num_workers) as executor:
        futures = [
            executor.submit(
                _process_instance,
                instance,
                config=config,
                output_dir=output_dir,
                mswea=mswea,
                resume=resume,
                redo_failed=redo_failed,
            )
            for instance in instances
        ]
        for future in concurrent.futures.as_completed(futures):
            records.append(future.result())
            _write_batch_reports(output_dir, records, config)
    if not records:
        _write_batch_reports(output_dir, records, config)


if __name__ == "__main__":
    main()
