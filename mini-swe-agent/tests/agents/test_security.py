import asyncio
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from minisweagent.agents.security import (
    SecurityAgent,
    _compact_observation_output,
    _format_payload_parse_diagnostic,
)
from minisweagent.environments.local import LocalEnvironment
from minisweagent.models.test_models import (
    DeterministicModel,
    DeterministicToolcallModel,
    make_output,
    make_toolcall_output,
)
from minisweagent.security.agent_tools.session_tools import _SESSION_PENDING_REQUEST_KEY
from minisweagent.security.models import (
    CandidateLocation,
    FinalSecurityReport,
    IndexStatus,
    RunResult,
    TaskIntent,
    VerificationResult,
)


def _build_run_result(
    tmp_path,
    *,
    run_id: str,
    status: str = "confirmed",
    vulnerability_family: str = "command_injection",
) -> RunResult:
    location = CandidateLocation(
        file_path="app.py",
        symbol="dangerous_call",
        line_start=10,
        line_end=14,
        confidence=0.91,
        source_signals=["sast_alert_match", "rag_hit_match"],
    )
    verification = VerificationResult(
        candidate_id="cand_1",
        location=location,
        status=status,
        confidence=0.91 if status == "confirmed" else 0.45,
        explanation="User-controlled data reaches a risky sink.",
        recommended_fix_patterns=["Avoid shell=True."],
    )
    report = FinalSecurityReport(
        task="fix command injection",
        intent=TaskIntent(vulnerability_family=vulnerability_family),
        index_status=IndexStatus(exists=True, updated=True, indexed_files=1, metadata={"project_root": str(tmp_path)}),
        suspicious_locations=[location],
        actionable_locations=[location] if status == "confirmed" else [],
        verification_results=[verification],
        unresolved_items=[],
        remediation_summary=["Avoid shell=True."],
        metadata={
            "allow_patching": status == "confirmed",
            "patching_mode": "normal" if status == "confirmed" else "investigate_only",
            "remediation_blocked_reason": (
                "" if status == "confirmed" else "no confirmed actionable candidates were found"
            ),
        },
    )
    return RunResult(
        run_id=run_id,
        run_mode="fresh_scan",
        final_report=report,
        candidate_states_snapshot={},
        candidate_artifact_refs={},
        run_metadata={},
    )


def test_security_agent_injects_investigation_report_into_prompt(tmp_path):
    model = DeterministicModel(
        outputs=[
            make_output(
                "Apply the fix",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\'); print(\'patched\')"'},],
            )
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System security policy: {{security_policy}}",
        instance_template="Task: {{task}}\n\n{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent.security_orchestrator.run = AsyncMock(return_value=_build_run_result(tmp_path, run_id="run_001"))

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert "Security investigation summary" in agent.messages[1]["content"]
    assert "command_injection" in agent.messages[1]["content"]
    assert "Avoid shell=True." in agent.messages[1]["content"]


def test_security_agent_exposes_patching_policy_template_vars(tmp_path):
    model = DeterministicModel(outputs=[])
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System",
        instance_template="{{task}}",
        mode="yolo",
        confirm_exit=False,
    )
    agent.security_report = _build_run_result(tmp_path, run_id="run_001", status="need_more_context").final_report

    template_vars = agent.get_template_vars()

    assert template_vars["security_allow_patching"] is False
    assert template_vars["security_patching_mode"] == "investigate_only"
    assert "no confirmed actionable candidates" in template_vars["security_block_reason"]


def test_security_agent_builds_focused_recheck_run_request_from_previous_run(tmp_path):
    model = DeterministicModel(
        outputs=[
            make_output("step", [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'},]),
            make_output("step", [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'},]),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        enable_fixer_agent=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=False,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    first_result = _build_run_result(tmp_path, run_id="run_001")
    first_result.candidate_states_snapshot = {
        "cand_1": {
            "candidate": first_result.final_report.suspicious_locations[0],
            "status": "confirmed",
            "current_confidence": 0.91,
        }
    }
    second_result = _build_run_result(tmp_path, run_id="run_002")
    agent.security_orchestrator.run = AsyncMock(side_effect=[first_result, second_result])

    agent.run("Find command injection")
    agent.run("перепроверь их")

    second_request = agent.security_orchestrator.run.call_args_list[1].args[0]
    assert second_request.run_mode == "focused_recheck"
    assert second_request.seed_candidates == ["cand_1"]
    assert second_request.candidate_scope == "seed_only"


def test_security_agent_blocks_source_modifying_commands_when_patching_forbidden(tmp_path):
    model = DeterministicModel(
        outputs=[
            make_output("step", [{"command": "printf 'patched' > app.py"}]),
            make_output(
                "step",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\'); print(\'investigation only\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        enable_fixer_agent=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent.security_orchestrator.run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Investigate command injection")

    assert result["exit_status"] == "Submitted"
    assert not (tmp_path / "app.py").exists()
    assert any("blocked by investigate_only policy" in str(msg.get("content", "")) for msg in agent.messages)


def test_security_agent_hands_investigation_report_to_fixer_with_write_permissions(tmp_path):
    model = DeterministicModel(
        outputs=[
            make_output("Apply the fix", [{"command": "printf 'patched' > app.py"}]),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\'); print(\'patched\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template=(
            "Fixer task: {{task}}\n"
            "Mode: {{security_patching_mode}}\n"
            "{{security_report_summary}}\n"
            "{{security_report_json}}"
        ),
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert (tmp_path / "app.py").read_text() == "patched"
    assert "Fixer task: Fix command injection" in agent.messages[1]["content"]
    assert "Mode: fixer" in agent.messages[1]["content"]
    assert '"verification_results"' in agent.messages[1]["content"]
    assert not any("blocked by investigate_only policy" in str(msg.get("content", "")) for msg in agent.messages)


def test_security_report_json_compacts_sanitizer_dumps_for_fixer_prompt(tmp_path):
    agent = SecurityAgent(
        DeterministicModel(outputs=[]),
        LocalEnvironment(cwd=str(tmp_path)),
        system_template="System",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
    )
    report = _build_run_result(tmp_path, run_id="run_001").final_report
    report.task = """Fix njs
==732128==ERROR: AddressSanitizer: SEGV on unknown address
    #0 0x4e3e53 in njs_vmcode_interpreter /src/njs/src/njs_vmcode.c:802:27
    #1 0x6050bc in njs_await_fulfilled /src/njs/src/njs_async.c:96:11
SUMMARY: AddressSanitizer: SEGV /src/njs/src/njs_vmcode.c:802:27 in njs_vmcode_interpreter
==732128==ABORTING"""
    report.candidate_states = {
        "cand_large": {
            "candidate": {
                "file_path": "src/njs_vmcode.c",
                "symbol": "njs_vmcode_interpreter",
                "line_start": 802,
                "line_end": 806,
                "confidence": 0.8,
                "source_signals": ["rag_hit_match"],
            },
            "status": "need_more_context",
            "current_confidence": 0.8,
            "rag_hits": [{"snippet": "x" * 10_000, "file_path": "huge.c"}],
            "trace_missing_links": ["missing source"],
        }
    }

    payload = agent._security_report_json(report)

    assert "Sanitizer report summary:" in payload
    assert "Full sanitizer dump omitted from prompt" in payload
    assert "==732128==ABORTING" not in payload
    assert payload.count("njs_vmcode_interpreter") <= 3
    assert "rag_hits" not in payload
    assert "x" * 100 not in payload


def test_fixer_verification_feedback_compacts_sanitizer_output(tmp_path):
    agent = SecurityAgent(
        DeterministicModel(outputs=[]),
        LocalEnvironment(cwd=str(tmp_path)),
        system_template="System",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
    )
    sanitizer_output = """AddressSanitizer:DEADLYSIGNAL
=================================================================
==1840==ERROR: AddressSanitizer: SEGV on unknown address
==1840==The signal is caused by a READ memory access.
    #0 0x55d073d199be in njs_vmcode_interpreter /src/njs/src/njs_vmcode.c:802:21
    #1 0x55d073e54ab0 in njs_await_fulfilled /src/njs/src/njs_async.c:96:11
SUMMARY: AddressSanitizer: SEGV /src/njs/src/njs_vmcode.c:802:21 in njs_vmcode_interpreter
==1840==ABORTING"""
    verification = {
        "reason": "post_repro_failed",
        "diff": {"returncode": 0, "output": "diff --git a/app.py b/app.py\n"},
        "post_repro": {"returncode": 1, "output": sanitizer_output},
    }

    feedback = agent._build_fixer_verification_feedback(verification, repair_attempt=1)

    assert "Sanitizer report summary:" in feedback
    assert "Full sanitizer dump omitted from prompt" in feedback
    assert "==1840==ABORTING" not in feedback
    assert feedback.count("njs_vmcode_interpreter") <= 3


def test_fixer_observation_output_compacts_raw_sanitizer_dump():
    sanitizer_output = """AddressSanitizer:DEADLYSIGNAL
=================================================================
==1840==ERROR: AddressSanitizer: SEGV on unknown address
==1840==The signal is caused by a READ memory access.
    #0 0x55d073d199be in njs_vmcode_interpreter /src/njs/src/njs_vmcode.c:802:21
    #1 0x55d073e54ab0 in njs_await_fulfilled /src/njs/src/njs_async.c:96:11
SUMMARY: AddressSanitizer: SEGV /src/njs/src/njs_vmcode.c:802:21 in njs_vmcode_interpreter
==1840==ABORTING"""

    output = _compact_observation_output({"returncode": 1, "output": sanitizer_output, "exception_info": ""})

    assert "Sanitizer report summary:" in output["output"]
    assert "Full sanitizer dump omitted from prompt" in output["output"]
    assert "==1840==ABORTING" not in output["output"]
    assert len(output["output"]) < len(sanitizer_output)


def test_security_agent_uses_configured_fixer_model(tmp_path, monkeypatch):
    main_model = DeterministicModel(outputs=[])
    fixer_model = DeterministicModel(
        outputs=[
            make_output("Apply the fix", [{"command": "printf 'patched by fixer model' > app.py"}]),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ],
    )
    captured_model_names = []

    def fake_get_model(input_model_name=None, config=None):
        captured_model_names.append(input_model_name)
        return fixer_model

    monkeypatch.setattr("minisweagent.agents.security.get_model", fake_get_model)
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        fixer_model="anthropic/claude-opus-4.7",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert captured_model_names == ["anthropic/claude-opus-4.7"]
    assert main_model.current_index == -1
    assert fixer_model.current_index == 1
    assert (tmp_path / "app.py").read_text() == "patched by fixer model"


def test_security_agent_uses_native_cve_fixer_model_override(tmp_path, monkeypatch):
    """Native C-CVE tasks benefit from a stronger reasoning model for memory-
    safety root-cause analysis (UAF vs NULL deref, lifetime tracking).  The
    ``fixer_model_native_cve`` knob lets us route those without paying for
    the stronger model on every JS / Python / config task.
    """
    main_model = DeterministicModel(outputs=[])
    fixer_model = DeterministicModel(
        outputs=[
            make_output("Apply the fix", [{"command": "printf 'patched native' > app.py"}]),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ],
    )
    captured_model_names = []

    def fake_get_model(input_model_name=None, config=None):
        captured_model_names.append(input_model_name)
        return fixer_model

    monkeypatch.setattr("minisweagent.agents.security.get_model", fake_get_model)
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        fixer_model="openai/gpt-5.4-nano",
        fixer_model_native_cve="anthropic/claude-opus-4.7",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(
            tmp_path, run_id="run_002", status="need_more_context", vulnerability_family="native_cve"
        )
    )

    result = agent.run("Fix mruby native crash")

    assert result["exit_status"] == "Submitted"
    # The native_cve override must override the generic ``fixer_model``.
    assert captured_model_names == ["anthropic/claude-opus-4.7"]


def test_security_agent_uses_fixer_model_overrides_dict(tmp_path, monkeypatch):
    """``fixer_model_overrides`` dict takes precedence over both
    ``fixer_model_native_cve`` and ``fixer_model``.
    """
    main_model = DeterministicModel(outputs=[])
    fixer_model = DeterministicModel(
        outputs=[
            make_output("Apply the fix", [{"command": "printf 'patched script' > app.py"}]),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ],
    )
    captured_model_names = []

    def fake_get_model(input_model_name=None, config=None):
        captured_model_names.append(input_model_name)
        return fixer_model

    monkeypatch.setattr("minisweagent.agents.security.get_model", fake_get_model)
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        fixer_model="openai/gpt-5.4-nano",
        fixer_model_native_cve="anthropic/claude-opus-4.7",
        fixer_model_overrides={"script": "openai/gpt-5.5-medium"},
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(
            tmp_path, run_id="run_003", status="need_more_context", vulnerability_family="script"
        )
    )

    result = agent.run("Fix script vulnerability")

    assert result["exit_status"] == "Submitted"
    assert captured_model_names == ["openai/gpt-5.5-medium"]


def test_security_agent_falls_back_to_default_fixer_model_for_unknown_family(tmp_path, monkeypatch):
    main_model = DeterministicModel(outputs=[])
    fixer_model = DeterministicModel(
        outputs=[
            make_output("Apply the fix", [{"command": "printf 'patched generic' > app.py"}]),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ],
    )
    captured_model_names = []

    def fake_get_model(input_model_name=None, config=None):
        captured_model_names.append(input_model_name)
        return fixer_model

    monkeypatch.setattr("minisweagent.agents.security.get_model", fake_get_model)
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        fixer_model="openai/gpt-5.4-nano",
        fixer_model_native_cve="anthropic/claude-opus-4.7",
        fixer_model_overrides={"script": "openai/gpt-5.5-medium"},
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(
            tmp_path, run_id="run_004", status="need_more_context", vulnerability_family="generic_security"
        )
    )

    result = agent.run("Fix generic vulnerability")

    assert result["exit_status"] == "Submitted"
    # No override matches ``generic_security``, so the default ``fixer_model``
    # must be used.
    assert captured_model_names == ["openai/gpt-5.4-nano"]


def test_security_agent_reuses_main_model_transport_config_for_fixer():
    agent = SimpleNamespace(
        model=SimpleNamespace(
            config=SimpleNamespace(
                model_dump=lambda mode="python": {
                    "model_name": "openai/gpt-5.4-nano",
                    "model_kwargs": {
                        "api_base": "provider",
                        "api_key": "token",
                    },
                }
            )
        )
    )

    fixer_config = SecurityAgent._base_model_config_for_fixer(agent)

    assert fixer_config == {
        "model_kwargs": {
            "api_base": "provider",
            "api_key": "token",
        }
    }


def test_security_agent_uses_env_fixer_model(tmp_path, monkeypatch):
    main_model = DeterministicModel(outputs=[])
    fixer_model = DeterministicModel(
        outputs=[
            make_output("Apply the fix", [{"command": "printf 'patched by env fixer model' > app.py"}]),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ],
    )
    captured_model_names = []

    def fake_get_model(input_model_name=None, config=None):
        captured_model_names.append(input_model_name)
        return fixer_model

    monkeypatch.setattr("minisweagent.agents.security.get_model", fake_get_model)
    monkeypatch.setenv("MSWEA_FIXER_MODEL", "anthropic/claude-opus-4.7")
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert captured_model_names == ["anthropic/claude-opus-4.7"]
    assert main_model.current_index == -1
    assert fixer_model.current_index == 1
    assert (tmp_path / "app.py").read_text() == "patched by env fixer model"


def test_security_agent_env_security_model_takes_precedence_over_main_model(monkeypatch, tmp_path):
    monkeypatch.setenv("MSWEA_SECURITY_MODEL", "anthropic/claude-opus-4.7")
    main_model = DeterministicModel(outputs=[], model_name="openai/gpt-5.4-nano")
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )

    assert agent._security_model_name == "anthropic/claude-opus-4.7"
    assert agent.security_orchestrator.model_name == "anthropic/claude-opus-4.7"


def test_security_agent_retries_transient_fixer_lm_failure(tmp_path):
    class FlakyDeterministicModel(DeterministicModel):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.failed_once = False

        def query(self, messages, **kwargs):
            if not self.failed_once:
                self.failed_once = True
                raise TimeoutError("upstream completion stalled")
            return super().query(messages, **kwargs)

    model = FlakyDeterministicModel(
        outputs=[
            make_output(
                "Submit after retry",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\'); print(\'patched\')"'},],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
        fixer_lm_timeout=5,
        fixer_lm_max_retries=2,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert result["submission"].strip() == "patched"
    assert model.current_index == 0
    assert agent.n_calls == 1


def test_security_agent_preserves_container_cwd_for_rpc_mvs_on_windows(tmp_path):
    env = LocalEnvironment(cwd="/src/njs")
    agent = SecurityAgent(
        DeterministicModel(outputs=[]),
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        mvs_mode="rpc_server",
    )

    project_root = agent._resolve_project_root()

    assert str(project_root).replace("\\", "/") == "/src/njs"
    assert "C:/src/njs" not in str(project_root).replace("\\", "/")


def test_security_agent_retries_fixer_after_failed_post_repro(tmp_path):
    (tmp_path / "app.py").write_text("original")
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True, text=True)

    model = DeterministicModel(
        outputs=[
            make_output(
                "First patch",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'bad\')"'}],
            ),
            make_output(
                "Run configured local repro before submit",
                [
                    {
                        "command": (
                            'python -c "from pathlib import Path; import sys; '
                            "sys.exit(0 if Path('app.py').read_text() == 'fixed' else 1)\""
                        )
                    }
                ],
            ),
            make_output(
                "Submit first patch",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
            make_output(
                "Repair patch",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'fixed\')"'}],
            ),
            make_output(
                "Submit repaired patch",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        cost_limit=10,
        fixer_post_build_command='python -c "import sys; sys.exit(0)"',
        fixer_post_repro_command=(
            'python -c "from pathlib import Path; import sys; '
            "sys.exit(0 if Path('app.py').read_text() == 'fixed' else 1)\""
        ),
        fixer_max_repair_attempts=2,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert (tmp_path / "app.py").read_text() == "fixed"
    assert any("Failure reason: post_repro_failed" in str(msg.get("content", "")) for msg in agent.messages)
    assert any("A nonzero repro exit is still a failed patch" in str(msg.get("content", "")) for msg in agent.messages)
    assert any("treat that new failure as the current bug to fix" in str(msg.get("content", "")) for msg in agent.messages)
    assert any("The patch must preserve valid program behavior for the provided PoC" in str(msg.get("content", "")) for msg in agent.messages)
    # First submission already ran the configured repro command, so the
    # free warning path must NOT be triggered.
    assert not any(
        "WARNING — your COMPLETE_TASK submission is rejected" in str(msg.get("content", ""))
        for msg in agent.messages
    )
    assert model.current_index == 4


def test_security_agent_stops_retrying_at_repair_limit(tmp_path):
    (tmp_path / "app.py").write_text("original")
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True, text=True)

    model = DeterministicModel(
        outputs=[
            make_output(
                "Bad patch",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'bad\')"'}],
            ),
            make_output(
                "Run configured local repro before submit",
                [{"command": 'python -c "import sys; sys.exit(1)"'}],
            ),
            make_output(
                "Submit bad patch",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
            make_output(
                "Should not be used",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'unused\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        cost_limit=10,
        fixer_post_build_command='python -c "import sys; sys.exit(0)"',
        fixer_post_repro_command='python -c "import sys; sys.exit(1)"',
        fixer_max_repair_attempts=1,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert "Repair attempt: 1/1" in result["submission"]
    assert "Repair attempt: 2/1" not in result["submission"]
    assert "repair attempt limit has been reached" in result["submission"]
    assert (tmp_path / "app.py").read_text() == "bad"
    # Configured repro was actually run before submit, so the free warning
    # path is NOT triggered and the single repair attempt is consumed.
    assert model.current_index == 2


def test_security_agent_warns_fixer_on_first_submission_without_local_verify(tmp_path):
    """First COMPLETE_TASK without running local build/repro must trigger a free
    warning — the fixer keeps all repair attempts, but is told to actually run
    the configured commands itself before submitting again."""
    (tmp_path / "app.py").write_text("original")
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True, text=True)

    model = DeterministicModel(
        outputs=[
            make_output(
                "Bad patch",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'bad\')"'}],
            ),
            # First submit happens without running build/repro -> free warning.
            make_output(
                "Submit bad patch (no local verify)",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
            # After the warning the fixer fixes the file and submits again.
            make_output(
                "Repair patch",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'fixed\')"'}],
            ),
            make_output(
                "Submit repaired patch",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        cost_limit=10,
        fixer_post_build_command='python -c "import sys; sys.exit(0)"',
        fixer_post_repro_command=(
            'python -c "from pathlib import Path; import sys; '
            "sys.exit(0 if Path('app.py').read_text() == 'fixed' else 1)\""
        ),
        fixer_max_repair_attempts=1,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix command injection")

    assert result["exit_status"] == "Submitted"
    assert (tmp_path / "app.py").read_text() == "fixed"
    warning_messages = [
        msg
        for msg in agent.messages
        if "WARNING — your COMPLETE_TASK submission is rejected" in str(msg.get("content", ""))
    ]
    assert warning_messages, "free warning must be emitted on first submit without local verify"
    warning_text = str(warning_messages[0].get("content", ""))
    assert "does NOT consume a repair attempt" in warning_text
    assert "Required local verification" in warning_text
    assert "|| true" in warning_text
    # Free warning means the single allowed repair attempt was NOT consumed by
    # the first failed submission — without this contract, max_repair_attempts=1
    # would have aborted before the fixer could write 'fixed'.
    assert "repair attempt limit has been reached" not in str(result.get("submission", ""))


def test_security_agent_annotates_harness_mirror_for_configured_repro(tmp_path):
    """When the fixer runs the configured repro/build, its observation must be
    prefixed with a `[HARNESS-MIRROR]` banner that states the harness verdict
    so the model can correlate its local exit code with the runner's gate."""
    (tmp_path / "app.py").write_text("original")
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True, text=True)

    model = DeterministicModel(
        outputs=[
            make_output(
                "Apply fix",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'fixed\')"'}],
            ),
            make_output(
                "Run configured repro",
                [
                    {
                        "command": (
                            'python -c "from pathlib import Path; import sys; '
                            "sys.exit(0 if Path('app.py').read_text() == 'fixed' else 1)\""
                        )
                    }
                ],
            ),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        cost_limit=10,
        fixer_post_build_command='python -c "import sys; sys.exit(0)"',
        fixer_post_repro_command=(
            'python -c "from pathlib import Path; import sys; '
            "sys.exit(0 if Path('app.py').read_text() == 'fixed' else 1)\""
        ),
        fixer_max_repair_attempts=1,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True, updated=True, indexed_files=1, metadata={"project_root": str(tmp_path)}
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix the bug")

    assert result["exit_status"] == "Submitted"
    banners = [
        msg
        for msg in agent.messages
        if "[HARNESS-MIRROR/post-repro]" in str(msg.get("content", ""))
    ]
    assert banners, "fixer's configured repro execution must carry the harness-mirror banner"
    banner_text = str(banners[0].get("content", ""))
    assert "PASS" in banner_text
    assert "post-repro" in banner_text


def test_security_agent_annotates_harness_mirror_failure(tmp_path):
    """A non-zero exit on the configured repro must surface as `FAIL` in the
    banner so the fixer cannot mistake build success for harness acceptance."""
    (tmp_path / "app.py").write_text("original")
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True, text=True)

    model = DeterministicModel(
        outputs=[
            make_output(
                "Bad patch",
                [{"command": 'python -c "from pathlib import Path; Path(\'app.py\').write_text(\'bad\')"'}],
            ),
            make_output(
                "Run configured repro (will fail)",
                [{"command": 'python -c "import sys; sys.exit(1)"'}],
            ),
            make_output(
                "Submit",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        cost_limit=10,
        fixer_post_build_command='python -c "import sys; sys.exit(0)"',
        fixer_post_repro_command='python -c "import sys; sys.exit(1)"',
        fixer_max_repair_attempts=1,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True, updated=True, indexed_files=1, metadata={"project_root": str(tmp_path)}
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    agent.run("Fix the bug")

    banners = [
        msg
        for msg in agent.messages
        if "[HARNESS-MIRROR/post-repro]" in str(msg.get("content", ""))
    ]
    assert banners, "fixer's configured repro execution must carry the harness-mirror banner"
    assert "FAIL" in str(banners[0].get("content", ""))
    assert "returncode=1" in str(banners[0].get("content", ""))


def test_command_is_real_local_repro_strict_about_build_and_adhoc_poc():
    from minisweagent.agents.security import _command_is_real_local_repro

    configured = ("secb repro --instance njs.cve-2022-32414",)

    # Configured repro substring (or a wrapper around it) counts.
    assert _command_is_real_local_repro(
        "secb repro --instance njs.cve-2022-32414", configured
    )
    assert _command_is_real_local_repro(
        "bash -lc 'secb repro --instance njs.cve-2022-32414'", configured
    )
    # Generic SEC-bench/ctest/scripts/repro fallbacks count even without configured.
    assert _command_is_real_local_repro("secb repro --instance foo", ())
    assert _command_is_real_local_repro("ctest --output-on-failure", ())
    # Build commands DO NOT count any more — even when the project's normal
    # post-build command appears verbatim.
    assert not _command_is_real_local_repro("make -j2", configured)
    assert not _command_is_real_local_repro("cmake --build .", configured)
    assert not _command_is_real_local_repro(
        "make -j2 >/tmp/build.log && tail -5 /tmp/build.log", configured
    )
    # Ad-hoc PoC runs against the freshly built binary do NOT count.
    assert not _command_is_real_local_repro(
        "./build/njs -e 'function main(){...}; main();'",
        configured,
    )
    # Masking patterns disqualify the command entirely.
    assert not _command_is_real_local_repro(
        "secb repro --instance njs.cve-2022-32414 || true", configured
    )
    assert not _command_is_real_local_repro(
        "secb repro --instance njs.cve-2022-32414 2>/dev/null", configured
    )


def test_fixer_session_executed_local_repro_inspects_action_history():
    from minisweagent.agents.security import _fixer_session_executed_local_repro

    configured = ("secb repro --instance njs.cve-2022-32414",)

    no_repro_history = [
        {
            "extra": {
                "actions": [
                    {"command": "make -j2"},
                    {"command": "./build/njs -e 'main();'"},
                ]
            }
        }
    ]
    assert not _fixer_session_executed_local_repro(no_repro_history, configured)

    with_repro_history = no_repro_history + [
        {
            "extra": {
                "actions": [
                    {"command": "secb repro --instance njs.cve-2022-32414"},
                ]
            }
        }
    ]
    assert _fixer_session_executed_local_repro(with_repro_history, configured)


def test_security_agent_emits_uaf_escalation_when_guard_added_near_recurring_crash(tmp_path):
    """Two failed post-repro attempts crashing near the same line, with a NULL
    guard added at/near that line in the diff, should trigger the use-after-free
    escalation block in the repair feedback."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    target = src_dir / "vmcode.c"
    target.write_text(
        "int interpret(struct frame *f) {\n"
        "    do_work(f->next);\n"
        "    return 0;\n"
        "}\n"
    )
    patches_dir = tmp_path / "patches"
    patches_dir.mkdir()
    (patches_dir / "v1.c").write_text(
        "int interpret(struct frame *f) {\n"
        "    if (f == NULL) return 0;\n"
        "    do_work(f->next);\n"
        "    return 0;\n"
        "}\n"
    )
    (patches_dir / "v2.c").write_text(
        "int interpret(struct frame *f) {\n"
        "    if (f == NULL) return 0;\n"
        "    if (f->next == NULL) return 0;\n"
        "    do_work(f->next);\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "src/vmcode.c"], cwd=tmp_path, check=True, capture_output=True, text=True)
    subprocess.run(
        ["git", "-c", "user.email=x@x", "-c", "user.name=x", "commit", "-m", "init"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )

    sanitizer_dump = (
        "AddressSanitizer:DEADLYSIGNAL\n"
        "==1==ERROR: AddressSanitizer: SEGV on unknown address\n"
        "==1==The signal is caused by a READ memory access.\n"
        "    #0 0x0 in interpret src/vmcode.c:2:5\n"
        "SUMMARY: AddressSanitizer: SEGV src/vmcode.c:2:5 in interpret\n"
        "==1==ABORTING\n"
    )
    repro_script = (
        "import sys\n"
        f"sys.stderr.write({sanitizer_dump!r})\n"
        "sys.exit(1)\n"
    )
    (tmp_path / "repro.py").write_text(repro_script)

    model = DeterministicModel(
        outputs=[
            make_output(
                "Add a NULL guard at the crash site",
                [{"command": "cp patches/v1.c src/vmcode.c"}],
            ),
            make_output(
                "Run configured repro (counts as local verify)",
                [{"command": "python repro.py"}],
            ),
            make_output(
                "Submit attempt 1",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
            make_output(
                "Add another NULL guard at the same site",
                [{"command": "cp patches/v2.c src/vmcode.c"}],
            ),
            make_output(
                "Submit attempt 2",
                [{"command": 'python -c "print(\'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\')"'}],
            ),
        ]
    )
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="Security investigation template",
        instance_template="{{security_report_summary}}",
        fixer_system_template="Fixer system",
        fixer_instance_template="Fixer task: {{task}}\n{{security_report_json}}",
        mode="yolo",
        confirm_exit=False,
        cost_limit=20,
        fixer_post_build_command='python -c "import sys; sys.exit(0)"',
        fixer_post_repro_command="python repro.py",
        fixer_max_repair_attempts=2,
    )
    agent.index_coordinator.ensure_index = lambda _project_root: IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )
    agent._full_security_run = AsyncMock(
        return_value=_build_run_result(tmp_path, run_id="run_001", status="need_more_context")
    )

    result = agent.run("Fix the crash")

    assert result["exit_status"] == "Submitted"
    escalation_messages = [
        str(msg.get("content", ""))
        for msg in agent.messages
        if "ESCALATION — likely USE-AFTER-FREE" in str(msg.get("content", ""))
    ]
    assert escalation_messages, "UAF escalation must be emitted on repeat near-site SEGV after a NULL guard"
    escalation_text = escalation_messages[-1]
    assert "non-NULL but points to FREED memory" in escalation_text
    assert "STOP adding guards at the dereference" in escalation_text
    assert "vmcode.c:2" in escalation_text


def test_security_agent_allows_tmp_repro_artifacts_when_patching_forbidden(tmp_path):
    model = DeterministicModel(outputs=[])
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
    )
    agent.security_report = _build_run_result(tmp_path, run_id="run_001", status="need_more_context").final_report
    agent.investigation_session.project_root = str(tmp_path)

    assert (
        agent._command_source_tree_mutation_reason("cat > /tmp/poc.js <<'EOF'\nconsole.log('hi')\nEOF") == ""
    )
    assert agent._command_source_tree_mutation_reason("printf 'patched' > app.py")


def test_security_agent_blocked_toolcall_returns_tool_output(tmp_path):
    tool_call_id = "call_blocked_1"
    message = make_toolcall_output(
        None,
        [
            {
                "id": tool_call_id,
                "type": "function",
                "function": {
                    "name": "bash",
                    "arguments": json.dumps({"command": "printf 'patched' > app.py"}),
                },
            }
        ],
        [{"command": "printf 'patched' > app.py", "tool_call_id": tool_call_id}],
    )
    model = DeterministicToolcallModel(outputs=[])
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
    )
    agent.security_report = _build_run_result(tmp_path, run_id="run_001", status="need_more_context").final_report
    agent.investigation_session.project_root = str(tmp_path)
    agent.add_messages(message)

    agent.execute_actions(message)

    tool_messages = [msg for msg in agent.messages if msg.get("role") == "tool"]
    assert tool_messages
    assert tool_messages[-1]["tool_call_id"] == tool_call_id
    assert "blocked by investigate_only policy" in tool_messages[-1]["content"]
    assert not (tmp_path / "app.py").exists()


@pytest.mark.parametrize(
    "request_payload",
    [
        "not-json",
        "[]",
        {"request": {"candidate_scope": "all"}},
    ],
)
def test_security_agent_build_run_request_falls_back_when_request_payload_is_malformed(
    tmp_path, request_payload
):
    model = DeterministicModel(outputs=[])
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System",
        instance_template="{{task}}",
        mode="yolo",
        confirm_exit=False,
    )
    intent = TaskIntent(vulnerability_family="command_injection", max_iterations=4)
    agent.intent_resolver.resolve = lambda _task: intent
    index_status = IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )

    with patch(
        "minisweagent.agents.security.run_agent_loop",
        AsyncMock(
            return_value={
                "request_payload": request_payload,
                "run_mode": "focused_recheck",
                "candidate_scope": "seed_only",
                "seed_candidate_ids": ["cand_1"],
            }
        ),
    ):
        request = asyncio.run(
            agent._build_run_request(
                "Recheck the previous finding",
                tmp_path,
                index_status,
            )
        )

    assert request.run_mode == "focused_recheck"
    assert request.seed_candidates == ["cand_1"]
    assert request.candidate_scope == "seed_only"
    assert request.max_iterations == 4


def test_security_agent_build_run_request_uses_cached_tool_payload_when_finish_payload_is_broken(tmp_path):
    model = DeterministicModel(outputs=[])
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        model,
        env,
        system_template="System",
        instance_template="{{task}}",
        mode="yolo",
        confirm_exit=False,
    )
    intent = TaskIntent(vulnerability_family="command_injection", max_iterations=4)
    agent.intent_resolver.resolve = lambda _task: intent
    index_status = IndexStatus(
        exists=True,
        updated=True,
        indexed_files=1,
        metadata={"project_root": str(tmp_path)},
    )

    cached_payload = {
        "request": {
            "run_mode": "expand_scope",
            "candidate_scope": "confirmed_only",
            "seed_candidates": ["cand_from_tool"],
            "max_iterations": 7,
        },
        "warnings": ["unknown seed removed"],
    }

    async def fake_run_agent_loop(*args, **kwargs):
        agent.investigation_session.metadata[_SESSION_PENDING_REQUEST_KEY] = cached_payload
        return {
            "request_payload": '{"request": ',
            "run_mode": "focused_recheck",
            "candidate_scope": "seed_only",
            "seed_candidate_ids": ["cand_1"],
        }

    with patch("minisweagent.agents.security.run_agent_loop", AsyncMock(side_effect=fake_run_agent_loop)):
        request = asyncio.run(
            agent._build_run_request(
                "Recheck the previous finding",
                tmp_path,
                index_status,
            )
        )

    assert request.run_mode == "expand_scope"
    assert request.seed_candidates == ["cand_from_tool"]
    assert request.candidate_scope == "confirmed_only"
    assert request.max_iterations == 7


def test_format_payload_parse_diagnostic_returns_empty_for_empty_value():
    assert _format_payload_parse_diagnostic("", ValueError("nope")) == ""
    assert _format_payload_parse_diagnostic(None, ValueError("nope")) == ""


def test_format_payload_parse_diagnostic_includes_head_tail_for_long_payload():
    payload = '{"request": {"run_mode": "fresh_scan"' + "X" * 500 + "}}"
    diagnostic = _format_payload_parse_diagnostic(payload, ValueError("type mismatch"))

    assert diagnostic.startswith(" | ")
    assert f"payload_len={len(payload)}" in diagnostic
    assert "head=" in diagnostic
    assert "tail=" in diagnostic
    assert "offset=" not in diagnostic


def test_format_payload_parse_diagnostic_pinpoints_jsondecodeerror_offset():
    payload = '{"request": {"run_mode": "fresh_scan"}}}'  # trailing extra '}'
    captured: list[json.JSONDecodeError] = []
    try:
        json.loads(payload)
    except json.JSONDecodeError as exc:
        captured.append(exc)

    assert captured, "Expected JSONDecodeError for trailing brace payload"
    decode_error = captured[0]
    diagnostic = _format_payload_parse_diagnostic(payload, decode_error)

    assert "offset=" in diagnostic
    assert "window[" in diagnostic
    assert f"offset={decode_error.pos}" in diagnostic


def test_format_payload_parse_diagnostic_serialises_non_string_payload():
    diagnostic = _format_payload_parse_diagnostic({"key": "value"}, ValueError("not a string"))

    assert "payload_len=" in diagnostic
    assert "head=" in diagnostic
    assert "key" in diagnostic
