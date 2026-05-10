"""Tool definitions for the SecurityAgent session-controller LLM step.

These tools let the LLM read session state and decide what kind of
RunRequest to build. They are used in a single forced-tool-call pattern
(tool_choice=_finish) rather than a full multi-step loop.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from minisweagent.security.llm_loop import ToolDef, make_finish_schema
from minisweagent.security.models import IndexStatus, InvestigationSession, RunResult, TaskIntent

if TYPE_CHECKING:
    from minisweagent.security.indexing import IndexCoordinator
    from minisweagent.security.intent import TaskIntentResolver


_SESSION_PENDING_REQUEST_KEY = "pending_run_request_payload"

# ------------------------------------------------------------------
# Finish schema for SecurityAgent (single forced call)
# ------------------------------------------------------------------

SESSION_FINISH_SCHEMA = make_finish_schema(
    description=(
        "Confirm your run decision and end the session step. "
        "Preferred flow: call build_run_request first, then pass its JSON output "
        "as request_payload here. "
        "Fallback flow: provide run_mode, seed_candidate_ids, and candidate_scope directly."
    ),
    properties={
        "request_payload": {
            "type": "string",
            "description": (
                "JSON string returned by build_run_request. "
                "When provided, this overrides the individual run_mode / seed / scope fields "
                "and the Python layer will construct the final RunRequest from it."
            ),
        },
        "run_mode": {
            "type": "string",
            "enum": ["fresh_scan", "focused_recheck", "expand_scope", "fix_and_reverify"],
            "description": "Fallback: investigation mode when request_payload is not provided.",
        },
        "seed_candidate_ids": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Fallback: candidate IDs to carry forward when request_payload is not provided.",
        },
        "candidate_scope": {
            "type": "string",
            "enum": ["all", "seed_only", "confirmed_only"],
            "description": "Fallback: candidate scope when request_payload is not provided.",
        },
        "reasoning": {
            "type": "string",
            "description": "Brief explanation of your decision (1-2 sentences).",
        },
    },
    required=[],
)


def make_session_tools(
    *,
    session: InvestigationSession,
    last_run_result: RunResult | None,
    coordinator: IndexCoordinator | None = None,
    project_root: Path | None = None,
    intent_resolver: TaskIntentResolver | None = None,
    task: str = "",
    intent: TaskIntent | None = None,
    index_status: IndexStatus | None = None,
) -> list[ToolDef]:
    """Build tool definitions for the SecurityAgent LLM decision step.

    ``coordinator`` and ``project_root`` are optional. When provided,
    the ``ensure_index`` tool is added so the LLM can query or trigger
    the project index before committing to a run mode.

    ``intent_resolver`` and ``task`` are optional. When both are provided,
    the ``resolve_intent`` read-only tool is added so the LLM can inspect
    the deterministic task profile before choosing a run mode.

    ``intent`` and ``index_status`` are optional pre-resolved values used
    by ``build_run_request`` to populate the normalized payload without
    letting the LLM author those fields free-form.
    """

    async def get_session_state() -> str:
        """Return a compact summary of the current investigation session."""
        known = session.known_candidate_ids
        last_run = session.last_run_result
        summary: dict[str, Any] = {
            "has_previous_run": last_run is not None,
            "known_candidate_count": len(known),
            "known_candidate_ids": known[:20],
        }
        if last_run:
            summary["last_run_id"] = last_run.run_id
            summary["last_run_mode"] = last_run.run_mode
            summary["last_run_metadata"] = last_run.run_metadata
        return json.dumps(summary)

    async def get_last_run_result() -> str:
        """Return candidate statuses from the last run (compact view)."""
        if not last_run_result:
            return json.dumps({"message": "No previous run available."})
        snapshot = last_run_result.candidate_states_snapshot
        compact = {
            cid: {
                "status": state.status,
                "confidence": state.current_confidence,
                "file_path": state.candidate.file_path,
                "trace_status": state.trace_result.trace_status if state.trace_result else None,
            }
            for cid, state in snapshot.items()
        }
        return json.dumps({"run_id": last_run_result.run_id, "candidates": compact})

    async def ensure_index(force: bool = False) -> str:
        """Check the project index status and trigger indexing if needed.

        Use this to understand whether the project has been indexed (and with
        which backend) before deciding the run_mode. Also use force=true when
        you know the codebase has changed since the last scan.

        Args:
            force: Re-index even if the snapshot is already up to date.
        """
        if coordinator is None or project_root is None:
            return json.dumps({"error": "IndexCoordinator not available."})
        status = await asyncio.to_thread(coordinator.ensure_index, project_root, force=force)
        return json.dumps(
            {
                "exists": status.exists,
                "created": status.created,
                "updated": status.updated,
                "backend": status.backend,
                "indexed_files": status.indexed_files,
                "stale_files": status.stale_files,
                "mvs_active": status.metadata.get("mvs_active", False),
                "joern_active": status.metadata.get("joern_active", False),
                "joern_status": status.metadata.get("joern_status", ""),
                "joern_health_phase": status.metadata.get("joern_health_phase", ""),
                "joern_file_count": status.metadata.get("joern_file_count", 0),
                "joern_method_count": status.metadata.get("joern_method_count", 0),
                "joern_call_count": status.metadata.get("joern_call_count", 0),
                "joern_language": status.metadata.get("joern_language", ""),
                "joern_requested_language": status.metadata.get("joern_requested_language", ""),
                "joern_structural_ok": status.metadata.get("joern_structural_ok", False),
                "joern_dataflow_ok": status.metadata.get("joern_dataflow_ok", False),
                "joern_load_mode": status.metadata.get("joern_load_mode", ""),
            }
        )

    async def resolve_intent(task_text: str = "") -> str:
        """Resolve the user task into a normalised security intent profile.

        This is a read-only inspection tool. It calls the same deterministic
        TaskIntentResolver that the orchestrator uses internally, so the intent
        the LLM sees is guaranteed to match what will actually drive the run.

        Use this when the user request references a specific vulnerability
        family, CWE, CVE, or security domain — the resolved profile tells you
        which SAST tools will be preferred, which search tags are most relevant,
        and how many iterations are expected.

        Args:
            task_text: The task string to resolve. If empty, the current task
                       provided at tool-build time is used.
        """
        if intent_resolver is None:
            return json.dumps({"error": "Intent resolver not available."})
        effective_task = task_text.strip() or task
        if not effective_task:
            return json.dumps({"error": "No task text provided and no default task available."})
        try:
            resolved = intent_resolver.resolve(effective_task)
            return resolved.model_dump_json()
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"error": f"Intent resolution failed: {exc}"})

    async def build_run_request(
        run_mode: str,
        candidate_scope: str,
        seed_candidate_ids: list[str] | None = None,
        reasoning: str = "",
    ) -> str:
        """Assemble and validate the normalized RunRequest payload for the next run.

        Call this after inspecting session state (and optionally the index and
        last run result). The returned JSON object contains:
        - ``request``: the full, validated request payload
        - ``normalized``: always true when no error occurred
        - ``warnings``: list of normalization messages (e.g. unknown seed IDs removed)
        - ``reasoning``: the reasoning string you passed in

        Pass the entire returned JSON string as ``request_payload`` when calling
        ``_finish``. The Python layer will construct the final RunRequest from it,
        injecting the deterministic intent and full candidate states automatically.

        Args:
            run_mode: Investigation mode for this run.
                      One of: fresh_scan, focused_recheck, expand_scope, fix_and_reverify.
            candidate_scope: Which candidates the orchestrator should focus on.
                             One of: all, seed_only, confirmed_only.
            seed_candidate_ids: Candidate IDs from the previous run to carry forward
                                 as seeds. IDs not present in the session are removed.
            reasoning: Brief explanation of your decision (included verbatim in output).
        """
        warnings_list: list[str] = []

        valid_modes = {"fresh_scan", "focused_recheck", "expand_scope", "fix_and_reverify"}
        if run_mode not in valid_modes:
            return json.dumps({
                "error": (
                    f"Invalid run_mode {run_mode!r}. "
                    f"Must be one of: {', '.join(sorted(valid_modes))}."
                ),
            })

        valid_scopes = {"all", "seed_only", "confirmed_only"}
        if candidate_scope not in valid_scopes:
            return json.dumps({
                "error": (
                    f"Invalid candidate_scope {candidate_scope!r}. "
                    f"Must be one of: {', '.join(sorted(valid_scopes))}."
                ),
            })

        # Normalize seeds: deduplicate (preserving order) and remove unknown IDs.
        raw_seeds: list[str] = list(seed_candidate_ids or [])
        known_ids: set[str] = set(session.known_candidate_ids)
        seen: set[str] = set()
        normalized_seeds: list[str] = []
        for sid in raw_seeds:
            if sid in seen:
                continue
            seen.add(sid)
            if sid not in known_ids:
                warnings_list.append(
                    f"Seed ID {sid!r} is not in session known_candidate_ids; removed."
                )
            else:
                normalized_seeds.append(sid)

        # Session-aware enforcement: no previous run → force fresh_scan.
        has_previous_run = session.last_run_result is not None or last_run_result is not None
        if not has_previous_run:
            if run_mode != "fresh_scan":
                warnings_list.append(
                    f"No previous run exists; overriding run_mode from {run_mode!r} to 'fresh_scan'."
                )
                run_mode = "fresh_scan"
            if normalized_seeds:
                warnings_list.append("No previous run exists; clearing seed_candidate_ids.")
                normalized_seeds = []
            if candidate_scope != "all":
                warnings_list.append(
                    f"No previous run exists; overriding candidate_scope from {candidate_scope!r} to 'all'."
                )
                candidate_scope = "all"

        # fresh_scan always clears seeds and prefers scope=all.
        if run_mode == "fresh_scan":
            if normalized_seeds:
                warnings_list.append("fresh_scan mode; clearing seed_candidate_ids.")
                normalized_seeds = []
            if candidate_scope != "all":
                warnings_list.append(
                    f"fresh_scan mode prefers candidate_scope='all'; "
                    f"overriding from {candidate_scope!r}."
                )
                candidate_scope = "all"

        # max_iterations from deterministic intent (LLM cannot override this).
        max_iters = intent.max_iterations if intent is not None else 2

        # Build a minimal previous_run_context (full candidate states are injected
        # by the Python layer when constructing the real RunRequest).
        effective_last = last_run_result or session.last_run_result
        prev_ctx: dict[str, Any] | None = None
        if effective_last is not None:
            prev_ctx = {"run_id": effective_last.run_id, "candidate_states": {}}

        # Serialize index_status for metadata.
        if index_status is not None:
            if hasattr(index_status, "model_dump"):
                index_status_dict: dict[str, Any] = index_status.model_dump()
            elif isinstance(index_status, dict):
                index_status_dict = dict(index_status)
            else:
                index_status_dict = {"backend": str(index_status)}
        else:
            index_status_dict = {}

        payload: dict[str, Any] = {
            "run_mode": run_mode,
            "project_root": str(project_root) if project_root is not None else "",
            "task": task,
            "seed_candidates": normalized_seeds,
            "candidate_scope": candidate_scope,
            "max_iterations": max_iters,
            "previous_run_context": prev_ctx,
            "metadata": {"index_status": index_status_dict},
        }

        normalized_payload = {
            "request": payload,
            "normalized": True,
            "warnings": warnings_list,
            "reasoning": reasoning,
        }
        session.metadata[_SESSION_PENDING_REQUEST_KEY] = normalized_payload
        return json.dumps(normalized_payload)

    schemas: list[dict] = [
        {
            "type": "function",
            "function": {
                "name": "get_session_state",
                "description": "Read a summary of the current investigation session (known candidates, last run).",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_last_run_result",
                "description": "Read the candidate statuses and confidences from the last investigation run.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "build_run_request",
                "description": (
                    "Assemble and validate the next RunRequest payload. "
                    "Call this after inspecting session state and the index. "
                    "Returns a normalized JSON object with the full request payload, "
                    "normalization warnings, and your reasoning. "
                    "Pass the entire returned JSON string as request_payload when calling _finish."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "run_mode": {
                            "type": "string",
                            "enum": [
                                "fresh_scan",
                                "focused_recheck",
                                "expand_scope",
                                "fix_and_reverify",
                            ],
                            "description": "Investigation mode for this run.",
                        },
                        "candidate_scope": {
                            "type": "string",
                            "enum": ["all", "seed_only", "confirmed_only"],
                            "description": "Which candidates the orchestrator should focus on.",
                        },
                        "seed_candidate_ids": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": (
                                "Candidate IDs from the previous run to carry forward as seeds. "
                                "Unknown IDs are dropped automatically."
                            ),
                        },
                        "reasoning": {
                            "type": "string",
                            "description": (
                                "Brief explanation of your decision (1-2 sentences). "
                                "Included verbatim in the returned payload."
                            ),
                        },
                    },
                    "required": ["run_mode", "candidate_scope"],
                },
            },
        },
    ]

    handlers: dict[str, Callable] = {
        "get_session_state": get_session_state,
        "get_last_run_result": get_last_run_result,
        "build_run_request": build_run_request,
    }

    if coordinator is not None and project_root is not None:
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": "ensure_index",
                    "description": (
                        "Check or build the project index. Returns backend type (mvs or metadata_snapshot), "
                        "indexed_files count, and stale_files count. "
                        "Call this when you need to know whether the codebase is fully indexed before scanning."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "force": {
                                "type": "boolean",
                                "description": "Re-index even if the snapshot is already current (default false).",
                            },
                        },
                    },
                },
            }
        )
        handlers["ensure_index"] = ensure_index

    if intent_resolver is not None:
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": "resolve_intent",
                    "description": (
                        "Resolve the user task into a normalised security intent profile. "
                        "Returns vulnerability_family, cwe_ids, cve_ids, search_focus, "
                        "preferred_tags, excluded_tags, enabled_sast_tools, query_expansions, "
                        "max_iterations, and metadata. "
                        "This is a read-only, deterministic call — use it to understand how the "
                        "system classifies the task before choosing run_mode."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "task_text": {
                                "type": "string",
                                "description": (
                                    "Task string to resolve. If omitted or empty, the current "
                                    "user task is used automatically."
                                ),
                            },
                        },
                    },
                },
            }
        )
        handlers["resolve_intent"] = resolve_intent

    return [(s, handlers[s["function"]["name"]]) for s in schemas]
