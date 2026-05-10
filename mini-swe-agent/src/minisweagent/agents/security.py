"""Security-focused agent built on top of the interactive agent flow."""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
from pathlib import Path
from typing import Any

from pydantic import Field

from minisweagent.agents.interactive import InteractiveAgent, InteractiveAgentConfig
from minisweagent.exceptions import FormatError, InterruptAgentFlow, LimitsExceeded, Submitted
from minisweagent.models import get_model
from minisweagent.security.agent_tools.session_tools import (
    _SESSION_PENDING_REQUEST_KEY,
    SESSION_FINISH_SCHEMA,
    make_session_tools,
)
from minisweagent.security.async_runtime import run_coroutine_with_clean_shutdown  # noqa: I001
from minisweagent.security.indexing import IndexCoordinator
from minisweagent.security.intent import TaskIntentResolver, merge_anchor_crash_sites
from minisweagent.security.llm_loop import run_agent_loop
from minisweagent.security.models import (
    CrashAnchor,
    FinalSecurityReport,
    InvestigationSession,
    RunRequest,
    RunResult,
)
from minisweagent.security.orchestrator import SecurityOrchestrator
from minisweagent.security.prompts import SECURITY_AGENT_PROMPT

logger = logging.getLogger("security.agent")

_SESSION_NO_TOOL_CALL_FALLBACK = {"run_mode": "fresh_scan"}
_SESSION_LLM_ERROR_FALLBACK = {"run_mode": "fresh_scan"}
_SESSION_MAX_STEPS_FALLBACK = {"run_mode": "fresh_scan"}
_UNCONDITIONAL_MUTATION_PATTERNS = (
    re.compile(r"(^|[;&|]\s*)(apply_patch|patch)\b"),
    re.compile(r"(^|[;&|]\s*)git\s+(apply|am|checkout|restore)\b"),
)
_REDIRECT_TARGET_PATTERN = re.compile(r"(?<!\d)(?:>>|>)\s*(?P<path>\"[^\"]+\"|'[^']+'|[^\s;&|]+)")
_TEE_TARGET_PATTERN = re.compile(r"\btee\b(?:\s+-a)?\s+(?P<path>\"[^\"]+\"|'[^']+'|[^\s;&|]+)")
_WRITE_CALL_TARGET_PATTERN = re.compile(
    r"(?:\.?write_text|\.?write_bytes)\(\s*(?P<path>\"[^\"]+\"|'[^']+')"
)
_OPEN_WRITE_TARGET_PATTERN = re.compile(
    r"open\(\s*(?P<path>\"[^\"]+\"|'[^']+')\s*,\s*(?P<mode>\"[^\"]+\"|'[^']+')"
)
_ENV_TMP_PREFIXES = ("$tmpdir", "${tmpdir}", "$temp", "${temp}", "$tmp", "${tmp}", "%temp%", "%tmp%")
_POSIX_TMP_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm")
_PATH_MUTATION_COMMANDS = {"cp", "mv", "rm", "mkdir", "touch", "install"}
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_SANITIZER_MARKER_RE = re.compile(
    r"(?:Address|UndefinedBehavior|Memory|Thread|Leak)Sanitizer|==\d+==(?:ERROR|WARNING):"
)
_SANITIZER_STACK_FRAME_RE = re.compile(r"^\s*#\d+\s+")
_SANITIZER_PID_PREFIX_RE = re.compile(r"^==\d+==")
# Captures stack frames like:
#   #0 0x55c0a3b40 in njs_string_match njs_string.c:1234:5
#   #1 0x... in main /workspace/src/main.c:42
# group("symbol") may include "<...>" or "::"; group("path") is the file path
# (possibly absolute, optionally drive-prefixed C:/...).  We accept any
# whitespace-delimited token between the frame number and the "in <symbol>"
# block so placeholder ASAN addresses like 0x55... still match.
_SANITIZER_FRAME_DETAIL_RE = re.compile(
    r"^\s*#(?P<frame>\d+)\s+(?:\S+\s+)?in\s+(?P<symbol>[\w:~<>?][\w:~<>?<>\.\[\]]*)"
    r"(?:\s*\([^)]*\))?\s+"
    r"(?P<path>(?:[A-Za-z]:[\\/])?[^\s:()][^\s:]*?\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|m|mm|rs|go|py|java|js|ts))"
    r"(?::(?P<line>\d+)(?::(?P<col>\d+))?)?"
)
# Captures "SUMMARY: AddressSanitizer: heap-buffer-overflow file.c:123:45 in symbol"
_SANITIZER_SUMMARY_RE = re.compile(
    r"SUMMARY:\s+(?P<sanitizer>\w+Sanitizer):\s+(?P<kind>[A-Za-z0-9_-]+)?\s*"
    r"(?P<path>(?:[A-Za-z]:[\\/])?[^\s:()][^\s:]*?\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|m|mm|rs|go|py|java|js|ts))"
    r"(?::(?P<line>\d+)(?::(?P<col>\d+))?)?"
    r"(?:\s+in\s+(?P<symbol>[\w:~<>?][\w:~<>?<>\.\[\]]*))?"
)
_FIXER_OBSERVATION_OUTPUT_LIMIT = 2500


class SecurityAgentConfig(InteractiveAgentConfig):
    analysis_root: str = ""
    retrieval_limit: int = 8
    max_prompt_findings: int = 8
    enable_retrieval: bool = True
    enable_sast: bool = True
    enable_graph: bool = True
    aci_repo_path: str = ""
    mvs_repo_path: str = ""
    mvs_mode: str = ""
    mvs_container_repo_path: str = "/opt/mcp-vector-search"
    mvs_container_runtime_path: str = "/opt/mvs-python"
    mvs_container_python: str = "python3"
    mvs_bootstrap_timeout: int = 900
    mvs_search_timeout: int = 180
    mvs_server_host: str = ""
    mvs_server_port: int = 0
    mvs_server_connect_timeout: float = 30.0
    joern_enabled: bool = False
    joern_mode: str = ""
    joern_container_runtime_path: str = "/opt/joern"
    joern_container_cache_path: str = "/opt/joern-cache"
    joern_bootstrap_timeout: int = 900
    joern_query_timeout: int = 180
    sast_tools: list[str] = Field(default_factory=lambda: ["semgrep", "bandit", "pip-audit", "safety"])
    security_policy: str = "known-cve-common"
    security_model: str = ""
    """Coarse fallback for **all** security subagents.

    Per-subagent slots (``orchestrator_model``, ``retrieval_model``,
    ``trace_model``, ``verification_model``) take precedence; this field only
    applies when an individual slot is empty.  Resolution chain for each
    subagent: ``<slot>_model`` → ``MSWEA_<SLOT>_MODEL`` env → ``security_model``
    → ``MSWEA_SECURITY_MODEL`` env → main agent model.
    """
    orchestrator_model: str = ""
    """LLM model for the security session + orchestrator loop.

    The session builds the RunRequest (run_mode, seeds, scope) and the
    orchestrator decides which retrieval/trace/verification calls to make and
    when to stop.  Both steps are reasoning-heavy so they share a single slot.
    Falls back to ``security_model`` and then to the main agent model.
    """
    retrieval_model: str = ""
    """LLM model for the retrieval subagent.

    Retrieval drives SAST tool selection and MVS/RAG queries.  Falls back to
    ``security_model`` and then to the main agent model.
    """
    trace_model: str = ""
    """LLM model for the trace subagent.

    Trace assembles source/sink/sanitizer chains via Joern + tree-sitter +
    MVS code reads.  Falls back to ``security_model`` and then to the main
    agent model.
    """
    verification_model: str = ""
    """LLM model for the verification subagent.

    Verification reads candidate evidence and emits the structured
    ``confirmed`` / ``rejected`` / ``need_more_context`` verdict that the
    orchestrator turns into actionable locations.  Falls back to
    ``security_model`` and then to the main agent model.
    """
    fixer_model: str = ""
    """Optional LLM model name for the fixer agent. Defaults to MSWEA_FIXER_MODEL, then the main agent model."""
    fixer_model_overrides: dict[str, str] = Field(default_factory=dict)
    """Per-vulnerability-family fixer model override.

    Keys are ``TaskIntent.vulnerability_family`` values (e.g. ``native_cve``,
    ``script``, ``generic_security``) and values are model identifiers (in the
    same format as ``fixer_model``).  When the active task intent matches a
    key, that model is used for the fixer agent instead of ``fixer_model``.
    Empty string entries fall back to ``fixer_model``.

    Rationale: native C / C++ CVEs benefit from stronger reasoning models for
    memory-safety root-cause analysis (UAF vs NULL deref, lifetime tracking),
    while JS / Python / config tasks usually do not.  This lets us route
    e.g. ``native_cve`` to a stronger model without paying for it on every
    task.
    """
    fixer_model_native_cve: str = ""
    """Convenience override for the very common ``native_cve`` family.

    Equivalent to setting ``fixer_model_overrides = {"native_cve": ...}`` but
    surface-level so existing TOML configs can opt into a stronger native-CVE
    fixer with a single key.  Also resolved from ``MSWEA_FIXER_MODEL_NATIVE_CVE``
    when the explicit field is empty.
    """
    enable_fixer_agent: bool = True
    """Run a separate fixer agent after the security investigation report is built."""
    fixer_system_template: str = """You are a security fix agent.
You receive a completed FinalSecurityReport from an investigation pipeline.
Your job is to make the smallest source change that fixes the reported vulnerability.

You are allowed to modify files in the checked-out source tree.
Prefer local proof from the repository, sanitizer output, and the investigation report over speculation.
If the report is inconclusive, inspect the referenced code and repro path, then make the best minimal fix you can justify.
Benchmark success requires the configured post-build command to pass and the configured post-repro command to exit 0.
A nonzero repro exit, even a non-sanitizer TypeError or handled runtime error, is still a failed patch.
Do not merely suppress the sanitizer crash or convert it into a language/runtime exception.
Do not create commits.
"""
    fixer_instance_template: str = """Patch the vulnerability described by this security investigation.

{{security_primary_target_block}}{{security_uaf_warning_block}}Task:
{{task}}

Project root: {{project_root}}
Security policy: {{security_policy}}
Fixer permissions: source edits are allowed.

Fix requirements:
{{security_fixer_requirements}}

Investigation summary:
{{security_report_summary}}

Compact FinalSecurityReport JSON:
```json
{{security_report_json}}
```

Workflow:
1. Review the report and inspect the referenced code before editing.
2. Apply the smallest safe fix in the checked-out source tree.
3. MANDATORY local verification before submitting (the harness re-runs these
   commands after submit; if you don't run them yourself first, your first
   submission will be wasted on trivial errors):
     - Build:  `{{security_post_build_command}}`  must exit 0.
     - Repro:  `{{security_post_repro_command}}`  must exit 0.
   When you run either of these commands yourself, the runner annotates your
   observation with a `[HARNESS-MIRROR/post-build]` or `[HARNESS-MIRROR/post-repro]`
   banner whose `Verdict:` line states what the harness will return after
   submit (PASS or FAIL with returncode).  Treat that banner as ground truth.
   Do NOT mask exit codes with `|| true`, `|| :`, `2>/dev/null`,
   `> /dev/null 2>&1`, `&> /dev/null`, or `; exit 0`. Treat such masking as a
   defect — it hides compile/runtime failures and will fail acceptance.
4. Treat any nonzero repro exit as a failed fix, even if the sanitizer crash is gone.
5. If post-repro fails with TypeError, assertion, abort, or any other nonzero
   exit, debug that failure next.
6. CRITICAL — distinguish symptom from root cause for memory-safety bugs:
     - If a NULL guard at the crash site does NOT make post-repro return 0,
       the dereferenced pointer is most likely *not* NULL but instead points
       to FREED memory (use-after-free). A pure NULL deref would have been
       silenced by the guard.
     - In that case, stop hardening the dereference site. Investigate the
       allocation, every free / release / realloc, and any code path that
       retains a reference to the object across async/error/longjmp/callback
       boundaries. Patch the lifetime, not the symptom (don't free while
       still in use; or invalidate the dangling pointer at free time; or
       re-acquire the pointer after operations that may have moved it).
7. Do not add another guard at the crash site unless it makes the configured
   post-repro command exit 0.
8. Finish by issuing `echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT` only after
   you have personally observed BOTH the build and repro commands exit 0.
"""
    fixer_requirements: str = (
        "Use FinalSecurityReport as the primary handoff artifact. Fix confirmed candidates first. "
        "If there are no confirmed candidates but the report contains sanitizer/crash evidence and high-signal "
        "investigation leads, validate the referenced path locally and patch the most likely root cause. "
        "Do not merely suppress crashes or convert them into uncaught TypeError/assertion failures; "
        "do not add a guard at the sanitizer crash site as the fix unless it makes the configured post-repro "
        "command exit 0 and preserves the intended semantics. "
        "The configured post-repro command must exit 0. "
        "Avoid broad refactors and do not edit unrelated files."
    )
    fixer_verify_before_submit: bool = True
    """Run local build/repro verification before accepting the fixer submission."""
    fixer_post_build_command: str = "secb build"
    fixer_post_repro_command: str = "timeout 10 secb repro"
    fixer_max_repair_attempts: int = 2
    """Number of automatic repair retries the fixer gets after a rejected
    submission before the runner gives up on the instance.

    Lowered from 4 to 2 after observing that on UAF-vs-NULL-guard scenarios
    the fixer typically uses the same flawed strategy across all attempts —
    extra retries just burn budget without producing a useful fix.  Two
    attempts give the fixer one shot at the obvious patch and one shot at
    the post-feedback escalation (which now also fires *before* the first
    attempt via :meth:`_build_proactive_uaf_warning_block` when applicable).
    """
    fixer_build_timeout: int = 600
    fixer_repro_timeout: int = 10
    fixer_lm_timeout: float = 180.0
    """Per-request timeout, in seconds, for fixer LLM calls. 0 disables the override."""
    fixer_lm_max_retries: int = 2
    """Retry fixer LLM calls after transient provider errors before aborting the SEC-bench instance."""


class SanitizingFixerAgent(InteractiveAgent):
    """Interactive fixer that keeps command observations prompt-sized."""

    lm_timeout: float = 0.0
    lm_max_retries: int = 1
    harness_post_build_command: str = ""
    harness_post_repro_command: str = ""

    def query(self) -> dict:
        """Query the fixer model with a bounded, fixer-specific retry budget."""
        attempts = max(1, int(self.lm_max_retries or 1))
        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                if 0 < self.config.step_limit <= self.n_calls or 0 < self.config.cost_limit <= self.cost:
                    raise LimitsExceeded(
                        {
                            "role": "exit",
                            "content": "LimitsExceeded",
                            "extra": {"exit_status": "LimitsExceeded", "submission": ""},
                        }
                    )

                query_kwargs: dict[str, Any] = {}
                if self.lm_timeout and self.lm_timeout > 0:
                    query_kwargs["timeout"] = self.lm_timeout

                message = self.model.query(self.messages, **query_kwargs)
                self.n_calls += 1
                self.cost += message.get("extra", {}).get("cost", 0.0)
                self.add_messages(message)
                return message
            except (FormatError, LimitsExceeded, KeyboardInterrupt):
                raise
            except Exception as exc:
                last_exc = exc
                if attempt >= attempts:
                    break
                logger.warning(
                    "security.agent: fixer LLM query failed attempt=%s/%s; retrying: %s",
                    attempt,
                    attempts,
                    exc,
                )

        assert last_exc is not None
        raise last_exc

    def execute_actions(self, message: dict) -> list[dict]:
        actions = message.get("extra", {}).get("actions", [])
        commands = [action["command"] for action in actions]
        outputs = []
        try:
            self._ask_confirmation_or_interrupt(commands)
            for action in actions:
                command = str(action.get("command") or "")
                executed = self.env.execute(action)
                executed = self._annotate_harness_mirror(command, executed)
                outputs.append(_compact_observation_output(executed))
        except Submitted as e:
            if len(outputs) < len(actions):
                outputs.append(self._build_submitted_output(e))
            self._check_for_new_task_or_submit(e)
        finally:
            result = self.add_messages(
                *self.model.format_observation_messages(message, outputs, self.get_template_vars())
            )
        return result

    def _annotate_harness_mirror(self, command: str, executed: dict[str, Any]) -> dict[str, Any]:
        """Prepend a `[HARNESS-MIRROR]` banner to ``output`` when ``command``
        matches the configured post-build / post-repro commands.

        This makes it explicit to the fixer that *this exact invocation* is
        what the harness will re-run after submit, so the observed exit code
        is the verdict the agent must believe — not a generic build hint.
        """
        if not isinstance(executed, dict):
            return executed
        cmd = (command or "").strip()
        if not cmd:
            return executed
        build_cmd = (self.harness_post_build_command or "").strip()
        repro_cmd = (self.harness_post_repro_command or "").strip()
        kind: str | None = None
        configured: str = ""
        if repro_cmd and repro_cmd in cmd:
            kind = "post-repro"
            configured = repro_cmd
        elif build_cmd and build_cmd in cmd:
            kind = "post-build"
            configured = build_cmd
        if kind is None:
            return executed
        returncode = executed.get("returncode")
        try:
            rc_int = int(returncode) if returncode is not None else None
        except (TypeError, ValueError):
            rc_int = None
        verdict = (
            "PASS — harness will accept this gate"
            if rc_int == 0
            else f"FAIL — harness will reject (returncode={returncode})"
        )
        banner = (
            f"[HARNESS-MIRROR/{kind}] You ran the configured `{configured}`.\n"
            f"This is exactly what the SEC-bench runner re-checks after submit.\n"
            f"Verdict: {verdict}.\n"
            "Submit only after BOTH harness gates (build and repro) report PASS.\n"
            "----- raw output below -----\n"
        )
        annotated = dict(executed)
        existing = annotated.get("output") or ""
        annotated["output"] = banner + str(existing)
        return annotated


class SecurityAgent(InteractiveAgent):
    """Interactive agent with a session-aware security investigation pipeline.

    The LLM decides which RunRequest to build (run_mode, seeds, scope) based
    on the session state. Each security subagent is also LLM-driven with a
    deterministic fallback.
    """

    def __init__(self, *args, config_class=SecurityAgentConfig, **kwargs):
        super().__init__(*args, config_class=config_class, **kwargs)
        self.security_report: FinalSecurityReport | None = None
        self.last_run_result: RunResult | None = None
        self.investigation_session = InvestigationSession()
        self.intent_resolver = TaskIntentResolver()
        self.index_coordinator = IndexCoordinator(
            mvs_repo_path=self.config.mvs_repo_path,
            mvs_mode=self.config.mvs_mode,
            execution_env=self.env,
            mvs_container_repo_path=self.config.mvs_container_repo_path,
            mvs_container_runtime_path=self.config.mvs_container_runtime_path,
            mvs_container_python=self.config.mvs_container_python,
            mvs_bootstrap_timeout=self.config.mvs_bootstrap_timeout,
            mvs_search_timeout=self.config.mvs_search_timeout,
            mvs_server_host=self.config.mvs_server_host,
            mvs_server_port=self.config.mvs_server_port,
            mvs_server_connect_timeout=self.config.mvs_server_connect_timeout,
            joern_enabled=self.config.joern_enabled,
            joern_mode=self.config.joern_mode,
            joern_container_runtime_path=self.config.joern_container_runtime_path,
            joern_container_cache_path=self.config.joern_container_cache_path,
            joern_bootstrap_timeout=self.config.joern_bootstrap_timeout,
            joern_query_timeout=self.config.joern_query_timeout,
        )

        # Resolve a model name per subagent slot.  Each slot has its own
        # explicit config field + env override; ``security_model`` is the
        # coarse fallback shared by all of them, and the main agent model is
        # the final default when nothing else is configured.
        self._orchestrator_model_name = self._resolve_subagent_model_name("orchestrator")
        self._retrieval_model_name = self._resolve_subagent_model_name("retrieval")
        self._trace_model_name = self._resolve_subagent_model_name("trace")
        self._verification_model_name = self._resolve_subagent_model_name("verification")
        # Backward-compat: external callers (and one existing test) read
        # ``_security_model_name`` directly.  The session loop that builds the
        # RunRequest is part of the orchestrator brain, so route both through
        # the orchestrator slot.
        self._security_model_name = self._orchestrator_model_name
        self.security_orchestrator = SecurityOrchestrator(
            retrieval_limit=self.config.retrieval_limit,
            aci_repo_path=self.config.aci_repo_path,
            mvs_repo_path=self.config.mvs_repo_path,
            mvs_mode=self.config.mvs_mode,
            execution_env=self.env,
            mvs_container_repo_path=self.config.mvs_container_repo_path,
            mvs_container_runtime_path=self.config.mvs_container_runtime_path,
            mvs_container_python=self.config.mvs_container_python,
            mvs_bootstrap_timeout=self.config.mvs_bootstrap_timeout,
            mvs_search_timeout=self.config.mvs_search_timeout,
            mvs_server_host=self.config.mvs_server_host,
            mvs_server_port=self.config.mvs_server_port,
            mvs_server_connect_timeout=self.config.mvs_server_connect_timeout,
            joern_enabled=self.config.joern_enabled,
            joern_mode=self.config.joern_mode,
            joern_container_runtime_path=self.config.joern_container_runtime_path,
            joern_container_cache_path=self.config.joern_container_cache_path,
            joern_bootstrap_timeout=self.config.joern_bootstrap_timeout,
            joern_query_timeout=self.config.joern_query_timeout,
            model_name=self._orchestrator_model_name,
            orchestrator_model_name=self._orchestrator_model_name,
            retrieval_model_name=self._retrieval_model_name,
            trace_model_name=self._trace_model_name,
            verification_model_name=self._verification_model_name,
        )

    # ------------------------------------------------------------------
    # Template variable injection
    # ------------------------------------------------------------------

    def get_template_vars(self, **kwargs) -> dict[str, Any]:
        base = super().get_template_vars(**kwargs)
        report = self.security_report
        policy_vars = self._security_policy_template_vars(report)
        if report is not None:
            base |= {
                "security_analysis_summary": report.to_prompt_context(
                    max_findings=self.config.max_prompt_findings,
                ),
                "security_report_summary": report.to_prompt_context(
                    max_findings=self.config.max_prompt_findings
                ),
                "security_findings_count": len(report.verification_results),
                "security_policy": self.config.security_policy,
            }
        else:
            base |= {
                "security_analysis_summary": "Security investigation report was not available.",
                "security_report_summary": "Security investigation report was not available.",
                "security_findings_count": 0,
                "security_policy": self.config.security_policy,
            }
        base |= policy_vars
        return base

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run(self, task: str = "", **kwargs) -> dict:
        project_root = self._resolve_project_root()
        logger.info(
            "security.agent: ensuring index project_root=%s mvs_mode=%s",
            project_root,
            self.config.mvs_mode or "(default)",
        )
        index_status = self.index_coordinator.ensure_index(project_root)
        logger.info(
            "security.agent: index status backend=%s indexed_files=%s updated=%s",
            index_status.backend,
            index_status.indexed_files,
            index_status.updated,
        )
        self.last_run_result = run_coroutine_with_clean_shutdown(
            self._full_security_run(task, project_root, index_status)
        )
        self.security_report = self.last_run_result.final_report
        logger.info(
            "security.agent: orchestration done run_id=%s run_mode=%s findings=%d meta=%s",
            self.last_run_result.run_id,
            self.last_run_result.run_mode,
            len(self.security_report.verification_results),
            self.last_run_result.run_metadata,
        )
        self.investigation_session.project_root = str(project_root)
        self.investigation_session.last_run_result = self.last_run_result
        self.investigation_session.run_history.append(self.last_run_result)
        self.investigation_session.known_candidate_ids = list(
            self.last_run_result.candidate_states_snapshot
        )
        self.extra_template_vars |= {
            "project_root": str(project_root),
            "security_analysis_summary": self.security_report.to_prompt_context(
                max_findings=self.config.max_prompt_findings
            ),
            "security_report_summary": self.security_report.to_prompt_context(
                max_findings=self.config.max_prompt_findings
            ),
            "security_findings_count": len(self.security_report.verification_results),
            "security_policy": self.config.security_policy,
            **self._security_policy_template_vars(self.security_report),
        }
        if self.config.enable_fixer_agent:
            return self._run_fixer_agent(task, project_root, **kwargs)
        return super().run(task, **kwargs)

    def _run_fixer_agent(self, task: str, project_root: Path, **kwargs) -> dict:
        """Hand the investigation report to a separate patching agent."""
        if self.security_report is None:
            raise RuntimeError("security fixer cannot run before a FinalSecurityReport is available")

        logger.info(
            "security.agent: handing off FinalSecurityReport to fixer agent run_id=%s allow_source_edits=true",
            self.last_run_result.run_id if self.last_run_result else "(unknown)",
        )
        fixer_model = self._build_fixer_model()
        logger.info(
            "security.agent: fixer model=%s",
            self._resolve_fixer_model_name() or self._model_name_for_log(fixer_model),
        )
        fixer = SanitizingFixerAgent(
            fixer_model,
            self.env,
            system_template=self.config.fixer_system_template,
            instance_template=self.config.fixer_instance_template,
            step_limit=self.config.step_limit,
            cost_limit=self.config.cost_limit,
            format_error_limit=self.config.format_error_limit,
            output_path=self.config.output_path,
            mode=self.config.mode,
            whitelist_actions=list(self.config.whitelist_actions),
            confirm_exit=self.config.confirm_exit,
        )
        fixer.lm_timeout = self.config.fixer_lm_timeout
        fixer.lm_max_retries = self.config.fixer_lm_max_retries
        fixer.harness_post_build_command = self.config.fixer_post_build_command or ""
        fixer.harness_post_repro_command = self.config.fixer_post_repro_command or ""
        primary_target_block = self._build_primary_target_block(self.security_report)
        uaf_warning_block = self._build_proactive_uaf_warning_block(self.security_report)
        fixer.extra_template_vars |= {
            **self.extra_template_vars,
            "project_root": str(project_root),
            "security_report_summary": self.security_report.to_prompt_context(
                max_findings=self.config.max_prompt_findings,
                for_fixer=True,
            ),
            "security_report_json": self._security_report_json(self.security_report, for_fixer=True),
            "security_fixer_requirements": self.config.fixer_requirements,
            "security_allow_patching": True,
            "security_patching_mode": "fixer",
            "security_block_reason": "",
            "security_post_build_command": self.config.fixer_post_build_command
            or "(no post-build command configured)",
            "security_post_repro_command": self.config.fixer_post_repro_command
            or "(no post-repro command configured)",
            "security_primary_target_block": primary_target_block,
            "security_uaf_warning_block": uaf_warning_block,
        }
        result = self._run_fixer_agent_loop(fixer, task, project_root, **kwargs)
        self.messages = fixer.messages
        self.cost += fixer.cost
        self.n_calls += fixer.n_calls
        self.consecutive_format_errors = fixer.consecutive_format_errors
        self.total_format_errors += fixer.total_format_errors
        return result

    def _run_fixer_agent_loop(
        self,
        fixer: InteractiveAgent,
        task: str,
        project_root: Path,
        **kwargs,
    ) -> dict:
        """Run the fixer and gate final submission on local patch verification."""
        fixer.extra_template_vars |= {"task": task, **kwargs}
        fixer.messages = []
        fixer.consecutive_format_errors = 0
        fixer.total_format_errors = 0
        fixer.add_messages(
            fixer.model.format_message(role="system", content=fixer._render_template(fixer.config.system_template)),
            fixer.model.format_message(role="user", content=fixer._render_template(fixer.config.instance_template)),
        )

        repair_attempts = 0
        warned_no_local_verify = False
        repro_history: list[tuple[str, int]] = []
        configured_repro_commands: tuple[str, ...] = (
            self.config.fixer_post_repro_command or "",
        )
        while True:
            try:
                fixer.step()
                fixer.consecutive_format_errors = 0
            except Submitted as exc:
                if not self.config.fixer_verify_before_submit:
                    fixer.add_messages(*exc.messages)
                    break

                verification = self._verify_fixer_submission(project_root)
                if verification["accepted"]:
                    logger.info("security.agent: fixer verification passed before submission")
                    fixer.add_messages(*exc.messages)
                    break

                reason = str(verification.get("reason", ""))
                # Only the configured repro command (substring) counts as a
                # real local verification.  Bare build steps (`make -j`) or
                # ad-hoc PoC runs (`./build/njs -e '...'`) do NOT — they
                # mislead the fixer into believing the patch passes when the
                # SEC-bench harness checks a stricter repro on its own.
                give_free_warning = (
                    not warned_no_local_verify
                    and reason
                    in {
                        "post_build_failed",
                        "post_repro_failed",
                        "post_repro_sanitizer_found",
                    }
                    and not _fixer_session_executed_local_repro(
                        fixer.messages, configured_repro_commands
                    )
                )

                if give_free_warning:
                    warned_no_local_verify = True
                    logger.warning(
                        "security.agent: fixer submitted without running configured local repro; "
                        "issuing free warning before consuming a repair attempt",
                    )
                    base_feedback = self._build_fixer_verification_feedback(
                        verification,
                        repair_attempt=repair_attempts,
                        final=False,
                    )
                    feedback = self._build_fixer_no_local_verify_warning(
                        verification, base_feedback
                    )
                    fixer.add_messages(
                        fixer.model.format_message(role="user", content=feedback)
                    )
                    continue

                uaf_escalation = ""
                new_crash_site: tuple[str, int] | None = None
                if reason == "post_repro_failed":
                    repro_output = str(
                        (verification.get("post_repro") or {}).get("output") or ""
                    )
                    new_crash_site = _extract_top_crash_site(
                        repro_output, project_root=project_root
                    )
                    if new_crash_site and repro_history:
                        diff_text = str(
                            (verification.get("diff") or {}).get("output") or ""
                        )
                        for prev_file, prev_line in reversed(repro_history):
                            if prev_file != new_crash_site[0]:
                                continue
                            if abs(prev_line - new_crash_site[1]) > 10:
                                continue
                            if _diff_added_null_guard_near(
                                diff_text, prev_file, prev_line
                            ) or _diff_added_null_guard_near(
                                diff_text, new_crash_site[0], new_crash_site[1]
                            ):
                                uaf_escalation = self._build_uaf_escalation_block(
                                    file_path=new_crash_site[0],
                                    line=new_crash_site[1],
                                    previous_line=prev_line,
                                )
                                break
                if new_crash_site:
                    repro_history.append(new_crash_site)

                repair_attempts += 1
                repair_limit_reached = repair_attempts >= self.config.fixer_max_repair_attempts
                feedback = self._build_fixer_verification_feedback(
                    verification,
                    repair_attempts,
                    final=repair_limit_reached,
                    uaf_escalation=uaf_escalation,
                )
                logger.warning(
                    "security.agent: fixer verification failed attempt=%s/%s reason=%s uaf_escalation=%s",
                    repair_attempts,
                    self.config.fixer_max_repair_attempts,
                    reason,
                    bool(uaf_escalation),
                )
                if repair_limit_reached:
                    submission = self._submission_from_exception(exc)
                    final_submission = f"{submission}\n\n{feedback}".strip()
                    fixer.add_messages(
                        fixer.model.format_message(
                            role="exit",
                            content=final_submission,
                            extra={"exit_status": "Submitted", "submission": final_submission},
                        )
                    )
                    break
                fixer.add_messages(fixer.model.format_message(role="user", content=feedback))
            except FormatError as exc:
                fixer.total_format_errors += 1
                fixer.consecutive_format_errors += 1
                fixer.add_messages(*exc.messages)
                if 0 < fixer.config.format_error_limit <= fixer.consecutive_format_errors:
                    fixer.add_messages(
                        fixer.model.format_message(
                            role="exit",
                            content="FormatErrorLimitExceeded",
                            extra={
                                "exit_status": "FormatErrorLimitExceeded",
                                "submission": "",
                                "consecutive_format_errors": fixer.consecutive_format_errors,
                                "total_format_errors": fixer.total_format_errors,
                            },
                        )
                    )
            except InterruptAgentFlow as exc:
                fixer.consecutive_format_errors = 0
                fixer.add_messages(*exc.messages)
            except Exception as exc:
                fixer.handle_uncaught_exception(exc)
                raise
            finally:
                fixer.save(fixer.config.output_path)

            if fixer.messages[-1].get("role") == "exit":
                break
        return fixer.messages[-1].get("extra", {})

    def _verify_fixer_submission(self, project_root: Path) -> dict[str, Any]:
        work_dir = self._fixer_work_dir(project_root)
        diff = self._execute_fixer_internal("git diff --binary", work_dir=work_dir, timeout=120)
        if diff.get("returncode") != 0:
            return {
                "accepted": False,
                "reason": "diff_collection_failed",
                "diff": diff,
            }
        if not str(diff.get("output") or "").strip():
            return {
                "accepted": False,
                "reason": "no_patch_collected",
                "diff": diff,
            }

        build_result: dict[str, Any] | None = None
        if self.config.fixer_post_build_command.strip():
            build_result = self._execute_fixer_internal(
                self.config.fixer_post_build_command,
                work_dir=work_dir,
                timeout=self.config.fixer_build_timeout,
            )
            if build_result.get("returncode") != 0:
                return {
                    "accepted": False,
                    "reason": "post_build_failed",
                    "diff": diff,
                    "post_build": build_result,
                }

        repro_result: dict[str, Any] | None = None
        if self.config.fixer_post_repro_command.strip():
            repro_result = self._execute_fixer_internal(
                self.config.fixer_post_repro_command,
                work_dir=work_dir,
                timeout=self.config.fixer_repro_timeout,
            )
            repro_output = str(repro_result.get("output") or "")
            if repro_result.get("returncode") != 0:
                return {
                    "accepted": False,
                    "reason": "post_repro_failed",
                    "diff": diff,
                    "post_build": build_result,
                    "post_repro": repro_result,
                    "sanitizer_found": _contains_sanitizer_failure(repro_output),
                }
            if _contains_sanitizer_failure(repro_output):
                return {
                    "accepted": False,
                    "reason": "post_repro_sanitizer_found",
                    "diff": diff,
                    "post_build": build_result,
                    "post_repro": repro_result,
                    "sanitizer_found": True,
                }

        return {
            "accepted": True,
            "reason": "verified",
            "diff": diff,
            "post_build": build_result,
            "post_repro": repro_result,
        }

    def execute_actions(self, message: dict) -> list[dict]:
        actions = message.get("extra", {}).get("actions", [])
        blocked_reasons = [
            self._command_source_tree_mutation_reason(str(action.get("command") or "").strip())
            for action in actions
        ]
        executable_commands = [
            str(action.get("command") or "").strip()
            for action, blocked_reason in zip(actions, blocked_reasons)
            if not blocked_reason
        ]
        outputs: list[dict[str, Any]] = []
        try:
            self._ask_confirmation_or_interrupt(executable_commands)
            for action, blocked_reason in zip(actions, blocked_reasons):
                command = str(action.get("command") or "").strip()
                if blocked_reason:
                    outputs.append(self._build_blocked_action_output(command, blocked_reason))
                    continue
                outputs.append(self.env.execute(action))
        except Submitted as e:
            if len(outputs) < len(actions):
                outputs.append(self._build_submitted_output(e))
            self._check_for_new_task_or_submit(e)
        finally:
            result = self.add_messages(
                *self.model.format_observation_messages(message, outputs, self.get_template_vars())
            )
        return result

    async def _full_security_run(
        self, task: str, project_root: Path, index_status: Any
    ) -> RunResult:
        """Build a RunRequest (LLM-driven or fallback) and run the orchestrator."""
        request = await self._build_run_request(task, project_root, index_status)
        return await self.security_orchestrator.run(request)

    # ------------------------------------------------------------------
    # LLM-driven RunRequest construction
    # ------------------------------------------------------------------

    async def _build_run_request(
        self, task: str, project_root: Path, index_status: Any
    ) -> RunRequest:
        """Use a single forced LLM call to decide run_mode, seeds, and scope."""
        intent = self.intent_resolver.resolve(task)
        self.investigation_session.metadata.pop(_SESSION_PENDING_REQUEST_KEY, None)

        if not self._security_model_name:
            return self._build_fallback_request(task, project_root, index_status, intent)

        tools = make_session_tools(
            session=self.investigation_session,
            last_run_result=self.last_run_result,
            coordinator=self.index_coordinator,
            project_root=project_root,
            intent_resolver=self.intent_resolver,
            task=task,
            intent=intent,
            index_status=index_status,
        )
        # Force a single _finish call (tool_choice on finish schema name).
        tools.append((SESSION_FINISH_SCHEMA, _noop_async))

        initial_message = _build_session_message(task, self.last_run_result)

        finish_args = await run_agent_loop(
            system_prompt=SECURITY_AGENT_PROMPT,
            tools=tools,
            initial_message=initial_message,
            model_name=self._security_model_name,
            max_steps=6,
            loop_name="security.session",
            no_tool_call_retry_limit=1,
            no_tool_call_reminder=(
                "Use the session tools to inspect prior runs/index state, or call _finish "
                "with a structured run request."
            ),
            no_tool_call_fallback=_SESSION_NO_TOOL_CALL_FALLBACK,
            llm_error_fallback=_SESSION_LLM_ERROR_FALLBACK,
            max_steps_fallback=_SESSION_MAX_STEPS_FALLBACK,
        )

        if finish_args is None or finish_args.get("_loop_stop_reason"):
            logger.info(
                "LLM session step unavailable; using deterministic fallback stop_reason=%s",
                (finish_args or {}).get("_loop_stop_reason", "unavailable"),
            )
            return self._build_fallback_request(task, project_root, index_status, intent)

        # Prefer the normalized payload from build_run_request when available.
        run_mode = "fresh_scan"
        seed_candidates: list[str] = []
        candidate_scope = "all"
        max_iterations = intent.max_iterations
        parsed_from_tool = False

        cached_payload = self.investigation_session.metadata.pop(_SESSION_PENDING_REQUEST_KEY, None)

        request_payload_raw = finish_args.get("request_payload")
        payload_sources: list[tuple[str, Any]] = []
        if request_payload_raw:
            payload_sources.append(("finish.request_payload", request_payload_raw))
        if isinstance(cached_payload, dict):
            payload_sources.append(("session.build_run_request", cached_payload))

        for payload_source, payload_value in payload_sources:
            try:
                payload_data = (
                    json.loads(payload_value)
                    if isinstance(payload_value, str)
                    else payload_value
                )
                if not isinstance(payload_data, dict):
                    raise ValueError(
                        f"{payload_source} must decode to an object, got {type(payload_data).__name__}"
                    )
                req_data: dict = payload_data.get("request", payload_data)
                if not isinstance(req_data, dict):
                    raise ValueError(
                        f"{payload_source} request field must be an object, got {type(req_data).__name__}"
                    )
                run_mode = req_data["run_mode"]
                seed_candidates = req_data.get("seed_candidates", [])
                candidate_scope = req_data.get("candidate_scope", "all")
                max_iterations = req_data.get("max_iterations", intent.max_iterations)
                parsed_from_tool = True
                logger.info("Using build_run_request payload from %s", payload_source)
                warnings = payload_data.get("warnings", [])
                if not isinstance(warnings, list):
                    warnings = [warnings]
                for w in warnings:
                    logger.info("build_run_request warning: %s", w)
                break
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Failed to parse build_run_request payload from %s (%s)%s",
                    payload_source,
                    exc,
                    _format_payload_parse_diagnostic(payload_value, exc),
                )

        if not parsed_from_tool:
            raw_mode: str = finish_args.get("run_mode", "fresh_scan")
            valid_modes = {"fresh_scan", "focused_recheck", "expand_scope", "fix_and_reverify"}
            run_mode = raw_mode if raw_mode in valid_modes else "fresh_scan"
            seed_candidates = finish_args.get("seed_candidate_ids") or []
            candidate_scope = finish_args.get("candidate_scope", "all")

        crash_anchors = _extract_crash_anchors(task, project_root=project_root)
        if crash_anchors:
            logger.info(
                "Extracted %d crash anchor(s) from sanitizer dump (top: %s:%d in %s)",
                len(crash_anchors),
                crash_anchors[0].file_path,
                crash_anchors[0].line,
                crash_anchors[0].symbol or "(unknown)",
            )
            # Native-CVE confirmation requires either a trace node or a
            # ``crash_site`` entry in intent metadata that matches the
            # candidate.  The intent resolver only sees the raw task text
            # via regex; structured anchors carry strictly more information
            # (column, frame, severity).  Fold them in so the verification
            # gate can mark candidates ``has_metadata_crash_site=True``.
            intent = merge_anchor_crash_sites(intent, crash_anchors)
        return RunRequest(
            run_mode=run_mode,
            project_root=str(project_root),
            task=task,
            intent=intent,
            seed_candidates=seed_candidates,
            previous_run_context={
                "run_id": self.last_run_result.run_id if self.last_run_result else None,
                "candidate_states": (
                    self.last_run_result.candidate_states_snapshot if self.last_run_result else {}
                ),
            },
            candidate_scope=candidate_scope,
            max_iterations=max_iterations,
            crash_anchors=crash_anchors,
            metadata={"index_status": index_status},
        )

    def _build_fallback_request(
        self, task: str, project_root: Path, index_status: Any, intent: Any
    ) -> RunRequest:
        """Deterministic RunRequest construction (fallback to original logic)."""
        run_mode = self._fallback_detect_run_mode(task)
        crash_anchors = _extract_crash_anchors(task, project_root=project_root)
        if crash_anchors:
            logger.info(
                "Extracted %d crash anchor(s) from sanitizer dump (top: %s:%d in %s)",
                len(crash_anchors),
                crash_anchors[0].file_path,
                crash_anchors[0].line,
                crash_anchors[0].symbol or "(unknown)",
            )
            intent = merge_anchor_crash_sites(intent, crash_anchors)
        return RunRequest(
            run_mode=run_mode,
            project_root=str(project_root),
            task=task,
            intent=intent,
            seed_candidates=self._fallback_seed_candidates_for_mode(run_mode),
            previous_run_context={
                "run_id": self.last_run_result.run_id if self.last_run_result else None,
                "candidate_states": (
                    self.last_run_result.candidate_states_snapshot if self.last_run_result else {}
                ),
            },
            candidate_scope=self._fallback_candidate_scope_for_mode(run_mode),
            max_iterations=intent.max_iterations,
            crash_anchors=crash_anchors,
            metadata={"index_status": index_status},
        )

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    def _resolve_project_root(self) -> Path:
        if self.config.analysis_root:
            if self._should_preserve_container_path(self.config.analysis_root):
                return Path(self.config.analysis_root)
            return Path(self.config.analysis_root).resolve()
        env_cwd = getattr(self.env.config, "cwd", "") if hasattr(self.env, "config") else ""
        if env_cwd:
            if self._should_preserve_container_path(env_cwd):
                return Path(env_cwd)
            return Path(env_cwd).resolve()
        return Path(os.getcwd()).resolve()

    def _should_preserve_container_path(self, raw_path: str) -> bool:
        """Avoid resolving Docker POSIX paths like /src/njs into C:/src/njs on Windows."""
        if os.name != "nt":
            return False
        if self.config.mvs_mode not in {"docker_exec", "rpc_server"} and self.config.joern_mode != "docker_exec":
            return False
        normalized = str(raw_path or "").replace("\\", "/").strip()
        return normalized.startswith("/") and not re.match(r"^/[A-Za-z]:", normalized)

    _SUBAGENT_SLOTS = ("orchestrator", "retrieval", "trace", "verification")

    def _resolve_subagent_model_name(self, slot: str) -> str:
        """Resolve the LLM model name for one security subagent slot.

        Resolution chain (first non-empty wins):
          1. ``<slot>_model`` config field on ``SecurityAgentConfig``.
          2. ``MSWEA_<SLOT>_MODEL`` environment variable.
          3. ``security_model`` config field (coarse fallback for all slots).
          4. ``MSWEA_SECURITY_MODEL`` environment variable.
          5. The main agent model name.

        Slot must be one of :pyattr:`_SUBAGENT_SLOTS`; passing anything else is
        a programming error and raises ``ValueError``.
        """
        if slot not in self._SUBAGENT_SLOTS:
            raise ValueError(
                f"unknown security subagent slot {slot!r}; expected one of {self._SUBAGENT_SLOTS}"
            )
        explicit = str(getattr(self.config, f"{slot}_model", "") or "").strip()
        if explicit:
            return explicit
        env_value = os.getenv(f"MSWEA_{slot.upper()}_MODEL", "").strip()
        if env_value:
            return env_value
        if self.config.security_model:
            return self.config.security_model
        if env_security := os.getenv("MSWEA_SECURITY_MODEL", "").strip():
            return env_security
        try:
            return self.model.config.model_name  # type: ignore[union-attr]
        except AttributeError:
            return ""

    def _resolve_security_model_name(self) -> str:
        """Backward-compat alias used by older call sites and one test.

        Returns the orchestrator slot's resolved model name, which is what
        used to be the single ``security_model`` value before per-subagent
        slots were introduced.
        """
        return self._resolve_subagent_model_name("orchestrator")

    def _resolve_fixer_model_name(self) -> str:
        """Resolve which fixer model identifier to use for the active intent.

        Resolution order (first non-empty wins):
          1. ``fixer_model_overrides[<vulnerability_family>]`` from config.
          2. ``fixer_model_native_cve`` (or ``MSWEA_FIXER_MODEL_NATIVE_CVE``)
             when the active family is ``native_cve``.
          3. ``fixer_model`` from config.
          4. ``MSWEA_FIXER_MODEL`` environment variable.
        Returns "" when nothing is configured (caller falls back to the main
        agent model).
        """
        intent_family = ""
        last_run = getattr(self, "last_run_result", None)
        if last_run is not None:
            try:
                intent_family = (last_run.final_report.intent.vulnerability_family or "").strip()
            except AttributeError:
                intent_family = ""
        if not intent_family:
            report = getattr(self, "security_report", None)
            if report is not None:
                try:
                    intent_family = (report.intent.vulnerability_family or "").strip()
                except AttributeError:
                    intent_family = ""

        overrides = dict(self.config.fixer_model_overrides or {})
        if intent_family and overrides.get(intent_family):
            return str(overrides[intent_family]).strip()
        if intent_family == "native_cve":
            native = (
                self.config.fixer_model_native_cve
                or os.getenv("MSWEA_FIXER_MODEL_NATIVE_CVE", "")
            ).strip()
            if native:
                return native
        return (self.config.fixer_model or os.getenv("MSWEA_FIXER_MODEL", "")).strip()

    def _build_fixer_model(self):
        """Build a dedicated fixer model when configured, otherwise reuse the main model."""
        fixer_model_name = self._resolve_fixer_model_name()
        if not fixer_model_name:
            return self.model
        return get_model(fixer_model_name, config=self._base_model_config_for_fixer())

    def _base_model_config_for_fixer(self) -> dict[str, Any]:
        """Reuse transport/provider settings from the main model for the fixer model."""
        try:
            model_config = self.model.config.model_dump(mode="python")  # type: ignore[union-attr]
        except AttributeError:
            return {}
        if not isinstance(model_config, dict):
            return {}
        model_config.pop("model_name", None)
        return model_config

    @staticmethod
    def _model_name_for_log(model: Any) -> str:
        try:
            return str(model.config.model_name)
        except AttributeError:
            return "(unknown)"

    def _security_report_json(self, report: FinalSecurityReport, *, for_fixer: bool = False) -> str:
        compact_payload = _compact_sanitizer_payload(
            _security_report_prompt_payload(report, for_fixer=for_fixer)
        )
        return json.dumps(compact_payload, indent=2, ensure_ascii=False)

    def _fixer_work_dir(self, project_root: Path) -> str:
        env_cwd = getattr(getattr(self.env, "config", None), "cwd", "")
        return str(env_cwd or project_root)

    def _execute_fixer_internal(self, command: str, *, work_dir: str, timeout: int) -> dict[str, Any]:
        if hasattr(self.env, "execute_internal"):
            return self.env.execute_internal(command, cwd=work_dir, timeout=timeout)
        return self.env.execute({"command": command}, cwd=work_dir, timeout=timeout)

    def _build_fixer_verification_feedback(
        self,
        verification: dict[str, Any],
        repair_attempt: int,
        *,
        final: bool = False,
        uaf_escalation: str = "",
    ) -> str:
        max_attempts = self.config.fixer_max_repair_attempts
        lines = [
            "Your previous submission was not accepted by local verification.",
            f"Repair attempt: {repair_attempt}/{max_attempts}.",
            f"Failure reason: {verification.get('reason', 'unknown')}.",
            "",
            "Benchmark acceptance requires post-build success and post-repro exit code 0 with no sanitizer output.",
            "A nonzero repro exit is still a failed patch, even if the sanitizer crash is gone.",
            "If the sanitizer failure changed into TypeError, assertion, abort, or another runtime exception,",
            "treat that new failure as the current bug to fix rather than as progress worth submitting.",
        ]
        if verification.get("reason") == "post_repro_failed":
            lines.extend(
                [
                    "The patch must preserve valid program behavior for the provided PoC.",
                    "Do not stop at the first null/guard check if post-repro still exits nonzero; inspect why that",
                    "runtime error is raised and repair the root cause with the smallest source change.",
                ]
            )
        if uaf_escalation:
            lines.extend(["", uaf_escalation.rstrip()])
        if final:
            lines.extend(
                [
                    "The configured repair attempt limit has been reached.",
                    "Submitting the last failed patch diagnostics instead of asking for another repair.",
                ]
            )
        else:
            lines.append(
                "Do not finish yet. Inspect the diagnostics below, revise the patch, and submit again only after it passes."
            )

        diff_output = str((verification.get("diff") or {}).get("output") or "").strip()
        if diff_output:
            lines.extend(["", "Current patch diff:", "```diff", _truncate_for_feedback(diff_output, limit=3000), "```"])

        for key, title in (
            ("post_build", "Post-build output"),
            ("post_repro", "Post-repro output"),
            ("diff", "Diff collection output"),
        ):
            result = verification.get(key)
            if not isinstance(result, dict):
                continue
            output = str(result.get("output") or "").strip()
            exception_info = str(result.get("exception_info") or "").strip()
            if not output and not exception_info:
                continue
            diagnostics = _compact_sanitizer_text(
                "\n".join(part for part in (exception_info, output) if part)
            )
            lines.extend(
                [
                    "",
                    f"{title} (returncode={result.get('returncode')}):",
                    "```text",
                    _truncate_for_feedback(diagnostics, limit=4000),
                    "```",
                ]
            )
        return "\n".join(lines)

    def _build_fixer_no_local_verify_warning(
        self,
        verification: dict[str, Any],
        base_feedback: str,
    ) -> str:
        """Compose the soft-warning feedback shown when the fixer submits without
        running the configured build/repro itself.

        Designed to *not* consume a repair attempt — the harness loop calls this
        only on the first such offence. The warning prepends a strong prelude to
        the regular verification feedback so the fixer still sees the diff and
        the build/repro diagnostics it ignored.
        """
        build_cmd = (self.config.fixer_post_build_command or "").strip()
        repro_cmd = (self.config.fixer_post_repro_command or "").strip()
        max_attempts = self.config.fixer_max_repair_attempts
        header_lines = [
            "WARNING — your COMPLETE_TASK submission is rejected because you did NOT run",
            "the configured repro command yourself before submitting.",
            "",
            "This warning does NOT consume a repair attempt. You still have all "
            f"{max_attempts} attempts.",
            "",
            "Why this matters: building is not enough, and an ad-hoc PoC run",
            "(e.g. `./build/njs -e '...'`) is NOT what the harness checks.  The",
            "harness re-runs the configured repro below; if you have not invoked",
            "exactly that command yourself, you have no evidence the patch holds.",
            "",
            "Required local verification (run BOTH yourself, observe each exit code):",
            f"  Build:  {build_cmd or '(no post-build command configured)'}",
            f"  Repro:  {repro_cmd or '(no post-repro command configured)'}",
            "",
            "The repro command must appear verbatim (or as a substring) in your",
            "shell action.  Do NOT mask its exit code.  The following patterns",
            "are forbidden inside the verification commands and will be treated",
            "as if you skipped the step:",
            "  || true   ||   ||  :   ||   ; true   ||   2>/dev/null   ||",
            "  > /dev/null 2>&1   ||   &> /dev/null   ||   ; exit 0",
            "",
            "Submit again only after BOTH commands return 0 in your own session.",
            "If they fail, fix the failure first; do not submit a patch you have",
            "not personally verified.",
            "",
            "--- Harness verification diagnostics for the rejected submission ---",
        ]
        return "\n".join(header_lines) + "\n" + base_feedback

    _UAF_GUIDANCE_BODY: str = (
        "STOP adding guards at the dereference. Investigate the lifetime instead:\n"
        "  1. Identify where the dereferenced object (and any parent container)\n"
        "     is ALLOCATED.\n"
        "  2. Identify EVERY site that frees / releases / reallocates it.\n"
        "  3. Find code paths that retain a pointer to the object after free —\n"
        "     in particular across async/await boundaries, longjmp / error\n"
        "     unwind, callback chains, vector/array realloc, and copy-on-write\n"
        "     ownership transfers.\n"
        "  4. Patch the lifetime, not the symptom: do not free while the pointer\n"
        "     is still in use, OR invalidate the dangling pointer at free time,\n"
        "     OR re-acquire the pointer after operations that may have moved/\n"
        "     freed the underlying storage."
    )
    """Shared lifetime-investigation guidance reused by both the post-failure
    escalation block and the proactive UAF warning.  Keeping it as a single
    string ensures the two messages don't drift apart over time."""

    def _build_uaf_escalation_block(
        self,
        *,
        file_path: str,
        line: int,
        previous_line: int | None = None,
    ) -> str:
        """Compose the use-after-free escalation block injected into repair feedback."""
        prev_hint = (
            f" (previous failed attempt crashed near line {previous_line})"
            if previous_line and previous_line != line
            else ""
        )
        return (
            "ESCALATION — likely USE-AFTER-FREE, not a NULL dereference.\n"
            f"Post-repro still SEGV's at {file_path}:{line}{prev_hint} after your patch\n"
            "added a NULL guard at/near the dereference site.\n"
            "If the pointer were truly NULL, your guard would have suppressed the crash.\n"
            "It does not. The pointer is therefore non-NULL but points to FREED memory.\n"
            "\n"
            f"{self._UAF_GUIDANCE_BODY}\n"
            "\n"
            "Useful next commands in your shell:\n"
            f"  - Open the function around {file_path}:{line} and locate the field\n"
            "    being dereferenced; trace where its container is allocated/freed.\n"
            f"  - `git log -L :<symbol>:{file_path}` to see recent ownership changes.\n"
            "  - Use the security agent's trace tools / mvs_search / Joern queries\n"
            "    for the allocation and free sites of the same struct."
        )

    _LIFETIME_PATTERN_KEYWORDS: tuple[str, ...] = (
        "lifetime",
        "ownership",
        "async",
        "await",
        "callback",
        "free",
        "release",
        "realloc",
        "use-after-free",
        "use after free",
        "uaf",
        "longjmp",
    )
    """Keywords in ``recommended_fix_patterns`` that mark this CVE as a
    likely lifetime / use-after-free issue rather than a plain NULL deref.
    Used by :meth:`_build_proactive_uaf_warning_block` to inject the UAF
    warning into the *first* fixer prompt instead of waiting for a failed
    repair attempt.
    """

    def _build_primary_target_block(self, report: FinalSecurityReport | None) -> str:
        """Render the "PRIMARY ROOT-CAUSE LOCATION" block for the fixer.

        Surfaces the top actionable candidate at the very top of the
        prompt — above the task description — so the fixer LLM anchors on
        the verified root cause instead of the ASAN top-of-stack.

        Empty string when there are no actionable candidates (the
        ``security_report_summary`` no-confirmed branch handles that
        scenario via :meth:`FinalSecurityReport.to_prompt_context`).
        """
        if report is None or not report.actionable_locations:
            return ""

        primary = report.actionable_locations[0]
        symbol = f"::{primary.symbol}" if primary.symbol else ""
        line_range = ""
        if primary.line_start is not None:
            line_range = f":{primary.line_start}"
            if primary.line_end and primary.line_end != primary.line_start:
                line_range = f"{line_range}-{primary.line_end}"
        signals = ", ".join(primary.source_signals[:3]) or "verification confirmed"

        crash_anchor = self._first_crash_site(report)
        crash_hint = ""
        if crash_anchor:
            crash_file = crash_anchor.get("file_path") or ""
            crash_line = crash_anchor.get("line")
            crash_symbol = crash_anchor.get("symbol") or ""
            normalized_primary = (primary.file_path or "").replace("\\", "/").lower().lstrip("./")
            normalized_crash = str(crash_file).replace("\\", "/").lower().lstrip("./")
            if normalized_crash and normalized_primary and normalized_crash != normalized_primary:
                line_repr = f":{int(crash_line)}" if isinstance(crash_line, int) and crash_line > 0 else ""
                symbol_repr = f" in {crash_symbol}" if crash_symbol else ""
                crash_hint = (
                    "\nNote: the sanitizer top-of-stack at "
                    f"`{crash_file}{line_repr}{symbol_repr}` is the crash *site*,"
                    " not the root cause.  The crash site is reachable from the"
                    " primary target above; patching the crash site directly"
                    " usually masks the bug or shifts it.  Open the primary"
                    " target file FIRST."
                )

        block = (
            "PRIMARY ROOT-CAUSE LOCATION (verified — patch this first):\n"
            f"  - {primary.file_path}{symbol}{line_range}"
            f"  confidence={primary.confidence:.2f}  signals={signals}"
        )
        if crash_hint:
            block += crash_hint
        return block + "\n\n"

    def _build_proactive_uaf_warning_block(self, report: FinalSecurityReport | None) -> str:
        """Inject the UAF-vs-NULL-guard warning into the *first* fixer prompt.

        Two trigger conditions, OR-combined:

        1. Top actionable candidate's file differs from the top sanitizer
           crash anchor — classic split between root cause (e.g. an async
           callback in ``njs_async.c``) and crash site (e.g. the bytecode
           interpreter in ``njs_vmcode.c``).  This was the exact failure
           mode on ``njs.cve-2022-32414`` where the fixer wasted four
           repair attempts adding NULL guards in the crash-site file.

        2. ``recommended_fix_patterns`` (or the verification result's
           supporting reasons) mention any of
           :pyattr:`_LIFETIME_PATTERN_KEYWORDS`.

        Family must be ``native_cve``; for other families the warning is
        irrelevant noise.  Returns an empty string when no trigger fires.
        """
        if report is None:
            return ""
        if (report.intent.vulnerability_family or "") != "native_cve":
            return ""

        primary = report.actionable_locations[0] if report.actionable_locations else None
        crash = self._first_crash_site(report)

        # Trigger 1: split between root cause and crash site.
        files_split = False
        if primary is not None and crash is not None:
            primary_file = (primary.file_path or "").replace("\\", "/").lower().lstrip("./")
            crash_file = str(crash.get("file_path") or "").replace("\\", "/").lower().lstrip("./")
            if primary_file and crash_file and primary_file != crash_file:
                files_split = True

        # Trigger 2: lifetime / async wording in remediation patterns or
        # supporting reasons.  Pull from both the report-level summary and
        # any per-candidate verification result that fed it.
        text_haystack: list[str] = list(report.remediation_summary or [])
        for result in report.verification_results or []:
            text_haystack.extend(result.recommended_fix_patterns or [])
            text_haystack.extend(result.supporting_reasons or [])
        haystack_lower = " ".join(text_haystack).lower()
        lifetime_hinted = any(token in haystack_lower for token in self._LIFETIME_PATTERN_KEYWORDS)

        if not files_split and not lifetime_hinted:
            return ""

        crash_file_repr = "(crash-site file)"
        if crash is not None:
            crash_file_repr = str(crash.get("file_path") or crash_file_repr)

        primary_repr = ""
        if primary is not None:
            primary_symbol = f" :: {primary.symbol}" if primary.symbol else ""
            primary_repr = f"{primary.file_path}{primary_symbol}"

        if files_split and primary_repr:
            context_line = (
                "The verification report locates the root cause in"
                f" `{primary_repr}`, not in the sanitizer top-of-stack file"
                f" `{crash_file_repr}`."
            )
        elif lifetime_hinted:
            context_line = (
                "Verification recommendations call out lifetime / async ownership;"
                " the bug is likely a use-after-free rather than a NULL dereference."
            )
        else:
            context_line = (
                "The pattern matches a use-after-free rather than a NULL dereference."
            )

        return (
            "PROACTIVE WARNING — pattern matches USE-AFTER-FREE, not a NULL dereference.\n"
            f"{context_line}\n"
            "Adding a NULL guard at the sanitizer crash site will most likely NOT\n"
            "make the configured post-repro command exit 0; it will only shift the\n"
            "crash.  Skip the guard-first attempt and go straight to the lifetime.\n"
            "\n"
            f"{self._UAF_GUIDANCE_BODY}\n\n"
        )

    def _first_crash_site(self, report: FinalSecurityReport | None) -> dict | None:
        """Return the first structured crash-site anchor from intent metadata.

        Crash sites are populated by :func:`merge_anchor_crash_sites` from
        sanitizer dumps; the first entry is the top-of-stack frame.  Returns
        ``None`` when no anchor is available.
        """
        if report is None:
            return None
        metadata = report.intent.metadata if isinstance(report.intent.metadata, dict) else {}
        sites = metadata.get("crash_sites")
        if not isinstance(sites, list):
            return None
        for site in sites:
            if isinstance(site, dict) and site.get("file_path"):
                return site
        return None

    def _submission_from_exception(self, exc: Submitted) -> str:
        submission_message = next(
            (msg for msg in exc.messages if msg.get("extra", {}).get("exit_status") == "Submitted"),
            {},
        )
        return str(submission_message.get("extra", {}).get("submission", submission_message.get("content", "")))

    def _security_policy_template_vars(
        self,
        report: FinalSecurityReport | None,
    ) -> dict[str, Any]:
        allow_patching = self._security_allow_patching(report)
        patching_mode = "normal" if allow_patching else "investigate_only"
        if report is not None:
            patching_mode = str(report.metadata.get("patching_mode") or patching_mode)
        return {
            "security_allow_patching": allow_patching,
            "security_patching_mode": patching_mode,
            "security_block_reason": self._security_block_reason(report),
        }

    def _security_allow_patching(self, report: FinalSecurityReport | None) -> bool:
        if report is None:
            return False
        if "allow_patching" in report.metadata:
            return bool(report.metadata.get("allow_patching"))
        if report.actionable_locations:
            return True
        return any(result.status == "confirmed" for result in report.verification_results)

    def _security_block_reason(self, report: FinalSecurityReport | None) -> str:
        if report is None:
            return "the investigation report is unavailable"
        reason = str(report.metadata.get("remediation_blocked_reason") or "").strip()
        if reason:
            return reason
        if self._security_allow_patching(report):
            return ""
        return "no confirmed actionable candidates were found"

    def _blocked_source_modifying_commands(self, message: dict) -> list[str]:
        if self._security_allow_patching(self.security_report):
            return []
        blocked: list[str] = []
        for action in message.get("extra", {}).get("actions", []):
            command = str(action.get("command") or "").strip()
            if command and self._command_source_tree_mutation_reason(command):
                blocked.append(command)
        return blocked

    def _command_source_tree_mutation_reason(self, command: str) -> str:
        if self._security_allow_patching(self.security_report):
            return ""
        stripped = command.strip()
        if not stripped:
            return ""
        if "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT" in stripped:
            return ""
        for pattern in _UNCONDITIONAL_MUTATION_PATTERNS:
            if pattern.search(stripped):
                return "it applies a patch or mutates tracked source state directly"
        for target in self._extract_repo_mutation_targets(stripped):
            if self._path_targets_source_tree(target):
                return f"it writes to source-tree target {target}"
        return ""

    def _build_blocked_action_output(self, command: str, blocked_reason: str) -> dict[str, Any]:
        reason = self._security_block_reason(self.security_report)
        message = (
            "blocked by investigate_only policy: "
            f"{blocked_reason}. "
            f"Reason: {reason}. "
            "Use read-only inspection or write only to ephemeral repro locations such as /tmp."
        )
        return {
            "output": message,
            "returncode": -1,
            "exception_info": message,
            "extra": {
                "blocked_by_policy": True,
                "blocked_reason": blocked_reason,
                "blocked_command": command,
            },
        }

    def _extract_repo_mutation_targets(self, command: str) -> list[str]:
        targets: list[str] = []
        for pattern in (_REDIRECT_TARGET_PATTERN, _TEE_TARGET_PATTERN, _WRITE_CALL_TARGET_PATTERN):
            for match in pattern.finditer(command):
                target = self._clean_path_token(match.group("path"))
                if target:
                    targets.append(target)
        for match in _OPEN_WRITE_TARGET_PATTERN.finditer(command):
            target = self._clean_path_token(match.group("path"))
            mode = self._clean_path_token(match.group("mode")).lower()
            if target and any(flag in mode for flag in ("w", "a", "x", "+")):
                targets.append(target)
        for line in command.splitlines():
            try:
                tokens = shlex.split(line, posix=True)
            except ValueError:
                continue
            if not tokens:
                continue
            cmd = tokens[0]
            non_option_tokens = [token for token in tokens[1:] if not token.startswith("-")]
            if cmd in {"cp", "mv"} and len(non_option_tokens) >= 2:
                targets.append(self._clean_path_token(non_option_tokens[-1]))
            elif cmd in {"install"} and non_option_tokens:
                targets.append(self._clean_path_token(non_option_tokens[-1]))
            elif cmd in {"rm", "mkdir", "touch"}:
                targets.extend(self._clean_path_token(token) for token in non_option_tokens)
            elif cmd in {"sed", "perl"} and any(token == "-i" or token.startswith("-i") for token in tokens[1:]):
                if non_option_tokens:
                    targets.append(self._clean_path_token(non_option_tokens[-1]))
        return [target for target in targets if target]

    def _path_targets_source_tree(self, path_text: str) -> bool:
        normalized_path = self._normalize_command_path(path_text)
        if not normalized_path:
            return False
        if self._is_ephemeral_command_path(normalized_path):
            return False
        if not self._is_absolute_command_path(normalized_path):
            return True
        project_root = self._normalize_command_path(
            self.investigation_session.project_root
            or self.extra_template_vars.get("project_root", "")
            or str(self._resolve_project_root())
        ).rstrip("/")
        if not project_root:
            return False
        return normalized_path == project_root or normalized_path.startswith(project_root + "/")

    def _is_ephemeral_command_path(self, path_text: str) -> bool:
        lowered = path_text.lower()
        if lowered.startswith(_ENV_TMP_PREFIXES):
            return True
        if any(lowered == prefix or lowered.startswith(prefix + "/") for prefix in _POSIX_TMP_PREFIXES):
            return True
        for env_name in ("TMPDIR", "TEMP", "TMP"):
            env_value = os.getenv(env_name, "")
            normalized = self._normalize_command_path(env_value).lower()
            if normalized and (lowered == normalized or lowered.startswith(normalized + "/")):
                return True
        return False

    def _is_absolute_command_path(self, path_text: str) -> bool:
        return path_text.startswith("/") or bool(re.match(r"^[A-Za-z]:/", path_text))

    def _clean_path_token(self, value: str) -> str:
        return self._normalize_command_path(value.strip())

    def _normalize_command_path(self, path_text: str) -> str:
        normalized = path_text.strip().strip("\"'")
        if normalized.startswith("./"):
            normalized = normalized[2:]
        return normalized.replace("\\", "/")

    # ------------------------------------------------------------------
    # Fallback decision methods (not the primary decision layer)
    # ------------------------------------------------------------------

    def _fallback_detect_run_mode(self, task: str) -> str:
        lowered = task.lower()
        if not self.last_run_result:
            return "fresh_scan"
        if any(token in lowered for token in ["перепроверь", "recheck", "verify again", "double check"]):
            return "focused_recheck"
        if any(token in lowered for token in ["expand", "расшир", "nearby", "рядом"]):
            return "expand_scope"
        if any(token in lowered for token in ["после правок", "reverify", "fix and verify", "after changes"]):
            return "fix_and_reverify"
        if any(token in lowered for token in ["full rescan", "полный перескан", "fresh scan"]):
            return "fresh_scan"
        return "focused_recheck"

    def _fallback_seed_candidates_for_mode(self, run_mode: str) -> list[str]:
        if not self.last_run_result:
            return []
        states = self.last_run_result.candidate_states_snapshot

        def _status(state: Any) -> str:
            if hasattr(state, "status"):
                return state.status
            if isinstance(state, dict):
                return str(state.get("status", ""))
            return ""

        if run_mode == "focused_recheck":
            confirmed = [cid for cid, state in states.items() if _status(state) == "confirmed"]
            return confirmed or list(states)
        if run_mode == "expand_scope":
            return [
                cid
                for cid, state in states.items()
                if _status(state) in {"confirmed", "need_more_context"}
            ]
        if run_mode == "fix_and_reverify":
            return [cid for cid, state in states.items() if _status(state) != "rejected"]
        return []

    def _fallback_candidate_scope_for_mode(self, run_mode: str) -> str:
        return {
            "fresh_scan": "all",
            "focused_recheck": "seed_only",
            "expand_scope": "confirmed_only",
            "fix_and_reverify": "seed_only",
        }.get(run_mode, "all")


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

async def _noop_async(**kwargs: Any) -> str:
    return json.dumps(kwargs)


def _contains_sanitizer_failure(output: str) -> bool:
    lowered = output.lower()
    return any(
        marker in lowered
        for marker in (
            "addresssanitizer",
            "undefinedbehaviorsanitizer",
            "memorysanitizer",
            "threadsanitizer",
            "runtime error:",
            "deadlysignal",
        )
    )


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _summarize_sanitizer_text(text: str, *, max_frames: int = 8, max_chars: int = 1400) -> str:
    clean = _strip_ansi(text)
    lines = clean.splitlines()
    if not _SANITIZER_MARKER_RE.search(clean):
        return clean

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
    parts.append("[Full sanitizer dump omitted from prompt; see trajectory/artifacts for raw output.]")
    return "\n".join(parts)[:max_chars].rstrip()


def _compact_sanitizer_text(text: str) -> str:
    clean = _strip_ansi(text.strip())
    if not _SANITIZER_MARKER_RE.search(clean):
        return clean

    lines = clean.splitlines()
    compacted: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if _SANITIZER_MARKER_RE.search(line):
            block = [line]
            index += 1
            while index < len(lines):
                block.append(lines[index])
                if "ABORTING" in lines[index]:
                    index += 1
                    break
                index += 1
            summary = _summarize_sanitizer_text("\n".join(block))
            if not compacted or compacted[-1] != summary:
                compacted.append(summary)
            continue
        compacted.append(line)
        index += 1
    return "\n".join(compacted).strip()


def _normalise_anchor_path(path: str, project_root: Path | None) -> str:
    """Normalise a sanitizer frame path to a project-relative POSIX path when possible.

    The function handles Windows-style absolute paths (``C:/...``), POSIX
    absolute paths (``/workspace/...``) and Docker-style mounts (``/src/``,
    ``/app/``) regardless of the host OS.  It is intentionally permissive: if
    no normalisation rule applies it returns the cleaned path as-is so that
    later stages can still display it.
    """
    if not path:
        return ""
    raw = path.strip().strip("()")
    cleaned = raw.replace("\\", "/")
    if project_root is None:
        return cleaned

    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        try:
            candidate = Path(cleaned)
            if candidate.is_absolute():
                try:
                    rel = candidate.resolve().relative_to(project_root.resolve())
                    return rel.as_posix()
                except (OSError, ValueError):
                    pass
        except (OSError, ValueError):
            pass
        try:
            project_str = project_root.resolve().as_posix().rstrip("/")
        except (OSError, ValueError):
            project_str = ""
        cleaned_lower = cleaned.lower()
        if project_str and cleaned_lower.startswith(project_str.lower() + "/"):
            return cleaned[len(project_str) + 1 :]
        parts = [part for part in cleaned.split("/") if part]
        project_name = project_root.name
        if project_name:
            for idx, part in enumerate(parts):
                if part.lower() == project_name.lower() and idx + 1 < len(parts):
                    return "/".join(parts[idx + 1 :])

        for marker in ("src", "source", "lib", "include"):
            for idx in range(len(parts) - 1, -1, -1):
                if parts[idx].lower() == marker and idx + 1 < len(parts):
                    return "/".join(parts[idx:])

        for marker in ("workspace", "app"):
            for idx, part in enumerate(parts):
                if part.lower() == marker and idx + 1 < len(parts):
                    return "/".join(parts[idx + 1 :])
        return cleaned

    return cleaned.lstrip("./")


def _extract_crash_anchors(
    task_text: str,
    *,
    project_root: Path | None = None,
    max_anchors: int = 5,
) -> list[CrashAnchor]:
    """Extract structured crash-site anchors from sanitizer/ASAN dumps embedded in `task_text`.

    The extractor recognises:
      * AddressSanitizer / UBSan / MemorySanitizer / ThreadSanitizer / LeakSanitizer dumps,
      * "SUMMARY: <Sanitizer>: <kind> <file>:<line>(:<col>) in <symbol>" lines, and
      * stack frames of the form "#N 0x... in <symbol> <path>:<line>(:<col>)".

    The first frame inside a sanitizer block is treated as the highest-priority
    anchor (frame=0). Duplicate (path,line) anchors are collapsed and the result
    is capped to `max_anchors` to avoid drowning the trace prompt.
    """
    if not task_text or not _SANITIZER_MARKER_RE.search(task_text):
        return []

    clean = _strip_ansi(task_text)
    lines = clean.splitlines()
    anchors: list[CrashAnchor] = []
    seen: set[tuple[str, int]] = set()
    in_block = False
    block_severity = ""

    def _push(
        *,
        path: str,
        line: int,
        col: int | None,
        symbol: str,
        frame: int | None,
        severity: str,
        raw: str,
    ) -> None:
        norm_path = _normalise_anchor_path(path, project_root)
        if not norm_path:
            return
        key = (norm_path, line)
        if key in seen:
            return
        seen.add(key)
        anchors.append(
            CrashAnchor(
                file_path=norm_path,
                line=line,
                column=col,
                symbol=symbol or "",
                frame=frame,
                severity=severity or "",
                source="asan",
                raw=raw.strip(),
            )
        )

    for raw_line in lines:
        # SUMMARY lines also contain the sanitizer name and would otherwise
        # match the marker regex, but we want to fall through to the SUMMARY
        # parser below so we don't reset the surrounding block state.
        if _SANITIZER_MARKER_RE.search(raw_line) and not raw_line.lstrip().startswith("SUMMARY:"):
            in_block = True
            block_severity = ""
            lower = raw_line.lower()
            for marker in (
                "heap-buffer-overflow",
                "stack-buffer-overflow",
                "global-buffer-overflow",
                "use-after-free",
                "use-after-scope",
                "double-free",
                "negative-size-param",
                "stack-overflow",
                "null-pointer-dereference",
                "signed-integer-overflow",
                "unsigned-integer-overflow",
                "shift-out-of-bounds",
                "object-size",
                "vptr",
                "runtime error:",
            ):
                if marker in lower:
                    block_severity = marker
                    break
            continue

        if not in_block:
            continue

        summary_match = _SANITIZER_SUMMARY_RE.search(raw_line)
        if summary_match and summary_match.group("path") and summary_match.group("line"):
            try:
                line_no = int(summary_match.group("line"))
            except ValueError:
                line_no = 0
            if line_no > 0:
                col_raw = summary_match.group("col")
                _push(
                    path=summary_match.group("path"),
                    line=line_no,
                    col=int(col_raw) if col_raw else None,
                    symbol=summary_match.group("symbol") or "",
                    frame=None,
                    severity=block_severity
                    or (summary_match.group("kind") or "")
                    or summary_match.group("sanitizer")
                    or "",
                    raw=raw_line,
                )
            continue

        frame_match = _SANITIZER_FRAME_DETAIL_RE.match(raw_line)
        if frame_match and frame_match.group("path"):
            try:
                line_no = int(frame_match.group("line") or 0)
            except ValueError:
                line_no = 0
            if line_no <= 0:
                continue
            col_raw = frame_match.group("col")
            try:
                frame_no: int | None = int(frame_match.group("frame"))
            except (TypeError, ValueError):
                frame_no = None
            _push(
                path=frame_match.group("path"),
                line=line_no,
                col=int(col_raw) if col_raw else None,
                symbol=frame_match.group("symbol") or "",
                frame=frame_no,
                severity=block_severity,
                raw=raw_line,
            )
            if len(anchors) >= max_anchors:
                break

        if "ABORTING" in raw_line:
            in_block = False
            block_severity = ""

    return anchors[:max_anchors]


def _compact_sanitizer_payload(value: Any) -> Any:
    if isinstance(value, str):
        return _compact_sanitizer_text(value)
    if isinstance(value, list):
        return [_compact_sanitizer_payload(item) for item in value]
    if isinstance(value, dict):
        return {key: _compact_sanitizer_payload(item) for key, item in value.items()}
    return value


def _compact_observation_output(output: dict[str, Any]) -> dict[str, Any]:
    compacted = dict(output)
    for key in ("output", "exception_info"):
        value = compacted.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        compacted[key] = _truncate_for_feedback(
            _compact_sanitizer_text(value),
            limit=_FIXER_OBSERVATION_OUTPUT_LIMIT,
        )
    return compacted


def _candidate_location_prompt_payload(location: Any) -> dict[str, Any]:
    data = location.model_dump(mode="json") if hasattr(location, "model_dump") else dict(location)
    return {
        "file_path": data.get("file_path", ""),
        "symbol": data.get("symbol", ""),
        "line_start": data.get("line_start"),
        "line_end": data.get("line_end"),
        "confidence": data.get("confidence"),
        "source_signals": list(data.get("source_signals", []) or [])[:4],
        "evidence_refs": list(data.get("evidence_refs", []) or [])[:8],
    }


def _verification_prompt_payload(result: Any) -> dict[str, Any]:
    data = result.model_dump(mode="json") if hasattr(result, "model_dump") else dict(result)
    payload = {
        "candidate_id": data.get("candidate_id", ""),
        "status": data.get("status", ""),
        "confidence": data.get("confidence"),
        "location": _candidate_location_prompt_payload(data.get("location", {})),
        "explanation": data.get("explanation", ""),
        "recommended_fix_patterns": list(data.get("recommended_fix_patterns", []) or [])[:6],
    }
    missing_links = data.get("missing_links")
    if missing_links:
        payload["missing_links"] = list(missing_links)[:6]
    return payload


def _candidate_state_prompt_payload(state: Any) -> dict[str, Any]:
    data = state.model_dump(mode="json") if hasattr(state, "model_dump") else dict(state)
    return {
        "candidate": _candidate_location_prompt_payload(data.get("candidate", {})),
        "status": data.get("status", ""),
        "current_confidence": data.get("current_confidence"),
        "source_signals": list(data.get("source_signals", []) or [])[:4],
        "trace_confidence": data.get("trace_confidence"),
        "trace_missing_links": list(data.get("trace_missing_links", []) or [])[:6],
        "last_verification_result": (
            _verification_prompt_payload(data["last_verification_result"])
            if data.get("last_verification_result")
            else None
        ),
        "followup_queries": list(data.get("followup_queries", []) or [])[:6],
        "recommended_fix_patterns": list(data.get("recommended_fix_patterns", []) or [])[:6],
        "explanation": data.get("explanation", ""),
    }


def _security_report_prompt_payload(report: FinalSecurityReport, *, for_fixer: bool = False) -> dict[str, Any]:
    metadata = {
        "run_mode": report.metadata.get("run_mode"),
        "backend_degradation_count": report.metadata.get("backend_degradation_count", 0),
        "backend_degradation_summaries": list(
            report.metadata.get("backend_degradation_summaries", []) or []
        )[:6],
        "analysis_degraded": bool(report.analysis_degraded),
        "allow_patching": report.metadata.get("allow_patching"),
        "patching_mode": report.metadata.get("patching_mode"),
        "actionable_candidate_count": report.metadata.get("actionable_candidate_count"),
        "suspicious_candidate_count": report.metadata.get("suspicious_candidate_count"),
        "remediation_blocked_reason": report.metadata.get("remediation_blocked_reason"),
    }
    if for_fixer:
        metadata |= {
            "allow_patching": True,
            "patching_mode": "fixer",
            "remediation_blocked_reason": "",
            "handoff_note": (
                "Fixer mode may patch after local validation even when the investigation "
                "did not produce Joern-confirmed actionable candidates."
            ),
        }
    return {
        "task": report.task,
        "intent": report.intent.model_dump(mode="json"),
        "index_status": report.index_status.model_dump(mode="json"),
        "suspicious_locations": [
            _candidate_location_prompt_payload(item)
            for item in report.suspicious_locations[:8]
        ],
        "actionable_locations": [
            _candidate_location_prompt_payload(item)
            for item in report.actionable_locations[:8]
        ],
        "verification_results": [
            _verification_prompt_payload(item)
            for item in report.verification_results[:8]
        ],
        "unresolved_items": [
            _candidate_location_prompt_payload(item)
            for item in report.unresolved_items[:8]
        ],
        "remediation_summary": list(report.remediation_summary[:8]),
        "candidate_states": {
            candidate_id: _candidate_state_prompt_payload(state)
            for candidate_id, state in list(report.candidate_states.items())[:8]
        },
        "metadata": metadata,
    }


def _truncate_for_feedback(text: str, *, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 80].rstrip() + "\n... <truncated verification output> ..."


def _format_payload_parse_diagnostic(payload_value: Any, exc: BaseException) -> str:
    """Format a compact diagnostic for `build_run_request` payload parse errors.

    Returns a string starting with a leading space (so it appends cleanly to the
    primary log line) containing:
      - payload length,
      - first 200 chars (head) and last 200 chars (tail),
      - computed character offset and ±60 char window for ``json.JSONDecodeError``.

    The model occasionally trails extra data after the JSON object closes
    (e.g. duplicate `}` for the mruby case in the run log).  This view lets
    us see the offending boundary without dumping the entire payload.
    """
    if payload_value is None:
        return ""
    if not isinstance(payload_value, str):
        try:
            text = json.dumps(payload_value, default=str)
        except Exception:
            text = repr(payload_value)
    else:
        text = payload_value
    if not text:
        return ""
    head = text[:200].replace("\n", "\\n")
    tail = text[-200:].replace("\n", "\\n") if len(text) > 200 else ""
    parts = [f"payload_len={len(text)}", f"head={head!r}"]
    if tail and tail != head:
        parts.append(f"tail={tail!r}")
    if isinstance(exc, json.JSONDecodeError):
        offset = int(getattr(exc, "pos", 0) or 0)
        if 0 <= offset <= len(text):
            window_lo = max(0, offset - 60)
            window_hi = min(len(text), offset + 60)
            window = text[window_lo:window_hi].replace("\n", "\\n")
            parts.append(f"offset={offset}")
            parts.append(f"window[{window_lo}:{window_hi}]={window!r}")
    return " | " + " ".join(parts)


_LOCAL_VERIFY_BUILD_PREFIXES: tuple[str, ...] = (
    "make",
    "cmake",
    "ninja",
    "secb build",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "cargo build",
    "cargo test",
    "cargo run",
    "go build",
    "go test",
    "go run",
    "pytest",
    "python -m pytest",
    "python -m unittest",
    "python -m pip install",
    "pip install -e",
    "npm run build",
    "npm test",
    "npm run test",
    "yarn build",
    "yarn test",
    "./configure",
    "bazel build",
    "bazel test",
    "meson",
    "tox",
    "rustc",
    "./build",
    "scripts/build",
)
_LOCAL_VERIFY_REPRO_PREFIXES: tuple[str, ...] = (
    "secb repro",
    "secb test",
    "make test",
    "make check",
    "ctest",
    "./repro",
    "scripts/repro",
)
_LOCAL_VERIFY_MASKING_PATTERNS: tuple[str, ...] = (
    "|| true",
    "|| :",
    "; true",
    "; :",
    "2>/dev/null",
    "2> /dev/null",
    "&>/dev/null",
    "&> /dev/null",
    "> /dev/null 2>&1",
    ">/dev/null 2>&1",
    "; exit 0",
    "; exit 0;",
    "|| exit 0",
)


def _command_is_real_local_verify(command: str, configured: tuple[str, ...] = ()) -> bool:
    """Best-effort detector for "did the fixer actually try to build/repro locally?".

    Returns True only when the command looks like a build/test/repro invocation that
    is *not* short-circuited or silenced by common masking patterns (`|| true`,
    redirecting stderr to /dev/null, etc). Configured commands (the harness's own
    `fixer_post_build_command` / `fixer_post_repro_command`) are matched as
    substrings so adapters with arbitrary wrappers (e.g. `bash -lc 'secb build'`)
    still count.

    Kept as a permissive fallback for callers that only care about *any* form of
    local verification.  The orchestrator now uses the stricter repro-only check
    (:func:`_command_is_real_local_repro`) instead — see the rationale there.
    """
    if not command:
        return False
    cmd = command.strip()
    if not cmd:
        return False
    lower = cmd.lower()
    for masker in _LOCAL_VERIFY_MASKING_PATTERNS:
        if masker in lower:
            return False
    for cfg in configured:
        cfg_norm = (cfg or "").strip()
        if cfg_norm and cfg_norm in cmd:
            return True
    haystack = f" {lower}"
    for prefix in _LOCAL_VERIFY_BUILD_PREFIXES + _LOCAL_VERIFY_REPRO_PREFIXES:
        prefix_norm = prefix.lower()
        if lower.startswith(prefix_norm):
            return True
        if f" {prefix_norm} " in haystack or f" {prefix_norm}\n" in haystack:
            return True
    return False


def _command_is_real_local_repro(
    command: str, configured_repro: tuple[str, ...] = ()
) -> bool:
    """Strict detector for "did the fixer actually run the configured repro?".

    Unlike :func:`_command_is_real_local_verify`, this rejects bare build steps
    (``make``, ``cmake``, ``./build``) and ad-hoc PoC invocations
    (``./build/njs -e '...'``) — only an invocation that:

    * contains a configured ``fixer_post_repro_command`` substring, OR
    * begins with a SEC-bench repro prefix (``secb repro``, ``secb test``,
      ``make test``, ``ctest``, ``./repro``, ``scripts/repro``), AND
    * is not silenced by any of :data:`_LOCAL_VERIFY_MASKING_PATTERNS`,

    counts as a real repro execution.  This matches the harness contract: only
    the configured repro reflects what the runner will check after submit.
    """
    if not command:
        return False
    cmd = command.strip()
    if not cmd:
        return False
    lower = cmd.lower()
    for masker in _LOCAL_VERIFY_MASKING_PATTERNS:
        if masker in lower:
            return False
    for cfg in configured_repro:
        cfg_norm = (cfg or "").strip()
        if cfg_norm and cfg_norm in cmd:
            return True
    haystack = f" {lower}"
    for prefix in _LOCAL_VERIFY_REPRO_PREFIXES:
        prefix_norm = prefix.lower()
        if lower.startswith(prefix_norm):
            return True
        if f" {prefix_norm} " in haystack or f" {prefix_norm}\n" in haystack:
            return True
    return False


def _fixer_session_executed_local_verify(
    messages: list[dict[str, Any]],
    configured: tuple[str, ...],
) -> bool:
    """True iff the fixer actually executed a non-masked build/repro command itself."""
    for msg in messages:
        actions = (msg.get("extra") or {}).get("actions") or []
        for action in actions:
            command = str((action or {}).get("command") or "")
            if _command_is_real_local_verify(command, configured):
                return True
    return False


def _fixer_session_executed_local_repro(
    messages: list[dict[str, Any]],
    configured_repro: tuple[str, ...],
) -> bool:
    """True iff the fixer actually executed the configured repro at least once."""
    for msg in messages:
        actions = (msg.get("extra") or {}).get("actions") or []
        for action in actions:
            command = str((action or {}).get("command") or "")
            if _command_is_real_local_repro(command, configured_repro):
                return True
    return False


def _extract_top_crash_site(
    text: str,
    *,
    project_root: Path | None,
) -> tuple[str, int] | None:
    """Pull the highest-priority crash site (file_path, line) from a sanitizer dump."""
    if not text:
        return None
    anchors = _extract_crash_anchors(text, project_root=project_root, max_anchors=1)
    if not anchors:
        return None
    top = anchors[0]
    if not top.file_path or not top.line:
        return None
    return (top.file_path, int(top.line))


_DIFF_FILE_HEADER_RE = re.compile(r"^\+\+\+ b/(?P<path>.+?)\s*$")
_DIFF_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<new>\d+)(?:,\d+)? @@")
_NULL_GUARD_RE = re.compile(
    r"if\s*\(\s*[^)]*?(?:==\s*(?:NULL|nullptr|0|None)|!\s*\w[\w\->\.\[\]]*\s*\))",
    re.IGNORECASE,
)


def _diff_added_null_guard_near(
    diff_text: str,
    file_path: str,
    line_no: int,
    *,
    radius: int = 12,
) -> bool:
    """Detect whether a unified diff added a NULL/empty guard within `radius` lines of `line_no`.

    Robust against `+++ b/...` paths that include a project prefix (e.g.
    `src/njs_vmcode.c` vs `njs/src/njs_vmcode.c`) by matching either an exact
    suffix or a prefix relationship.
    """
    if not diff_text or not file_path or not line_no:
        return False
    target = file_path.replace("\\", "/").lstrip("/")
    target_basename = target.rsplit("/", 1)[-1]
    relevant = False
    current_new_line = 0
    for raw in diff_text.splitlines():
        header_match = _DIFF_FILE_HEADER_RE.match(raw)
        if header_match:
            current_path = header_match.group("path").replace("\\", "/").lstrip("/")
            relevant = bool(
                current_path == target
                or current_path.endswith("/" + target)
                or target.endswith("/" + current_path)
                or current_path.endswith("/" + target_basename)
                and target_basename
            )
            current_new_line = 0
            continue
        if not relevant:
            continue
        hunk_match = _DIFF_HUNK_HEADER_RE.match(raw)
        if hunk_match:
            current_new_line = int(hunk_match.group("new"))
            continue
        if not raw:
            current_new_line += 1
            continue
        if raw.startswith("+++") or raw.startswith("---"):
            continue
        if raw.startswith("+"):
            if abs(current_new_line - line_no) <= radius:
                if _NULL_GUARD_RE.search(raw[1:]):
                    return True
            current_new_line += 1
        elif raw.startswith(" "):
            current_new_line += 1
        # '-' lines do not advance the new-side line counter.
    return False


def _get_state_status(state: Any) -> str:
    """Extract status from a CandidateState or its dict representation."""
    if hasattr(state, "status"):
        return str(state.status)
    if isinstance(state, dict):
        return str(state.get("status", ""))
    return ""


def _build_session_message(task: str, last_run_result: RunResult | None) -> str:
    lines = [f"User task: {task}"]
    if last_run_result:
        lines.append(f"Previous run: {last_run_result.run_id} (mode={last_run_result.run_mode})")
        snapshot = last_run_result.candidate_states_snapshot
        status_counts: dict[str, int] = {}
        for state in snapshot.values():
            s = _get_state_status(state)
            status_counts[s] = status_counts.get(s, 0) + 1
        lines.append(f"Previous candidate statuses: {status_counts}")
    else:
        lines.append("No previous investigation run.")
    lines.append(
        "\nDecide: is this a fresh_scan, focused_recheck, expand_scope, or fix_and_reverify? "
        "Call get_session_state (and optionally get_last_run_result / ensure_index) for detail, "
        "then call build_run_request to assemble and validate the request payload, "
        "and finally call _finish with the result as request_payload."
    )
    return "\n".join(lines)
