"""Tests for per-subagent LLM model routing.

The security stack has four subagents (orchestrator, retrieval, trace,
verification), each independently configurable via its own ``<slot>_model``
config field or ``MSWEA_<SLOT>_MODEL`` env var.  ``security_model`` is
preserved as a coarse fallback for backward compatibility, and the main
agent model is the final default.

These tests pin the contract so a future refactor cannot silently
collapse all four slots back onto a single model.
"""

from __future__ import annotations

import pytest

from minisweagent.environments.local import LocalEnvironment
from minisweagent.models.test_models import DeterministicModel
from minisweagent.security.orchestrator import SecurityOrchestrator


def test_orchestrator_accepts_per_subagent_model_overrides():
    """``SecurityOrchestrator`` must thread one model name per subagent.

    This is the wiring contract the agent layer relies on; without it
    ``orchestrator_model`` could be set in config but silently ignored
    for retrieval/trace/verification.
    """
    orchestrator = SecurityOrchestrator(
        orchestrator_model_name="openai/gpt-5.4-mini",
        retrieval_model_name="openai/gpt-5.4-nano",
        trace_model_name="openai/gpt-5.4-nano",
        verification_model_name="openai/gpt-5.4-mini",
    )

    assert orchestrator.model_name == "openai/gpt-5.4-mini"
    assert orchestrator.retrieval.model_name == "openai/gpt-5.4-nano"
    assert orchestrator.trace.model_name == "openai/gpt-5.4-nano"
    assert orchestrator.verification.model_name == "openai/gpt-5.4-mini"


def test_orchestrator_falls_back_to_legacy_model_name_when_slots_empty():
    """Backward compat: callers that still pass only ``model_name`` keep
    the old behaviour where every subagent picks up the same model.
    """
    orchestrator = SecurityOrchestrator(model_name="legacy-model")

    assert orchestrator.model_name == "legacy-model"
    assert orchestrator.retrieval.model_name == "legacy-model"
    assert orchestrator.trace.model_name == "legacy-model"
    assert orchestrator.verification.model_name == "legacy-model"


def test_orchestrator_per_slot_overrides_take_precedence_over_legacy():
    """Mixed config: legacy ``model_name`` covers slots that were not
    explicitly overridden, while explicit slots win where set.
    """
    orchestrator = SecurityOrchestrator(
        model_name="legacy-model",
        verification_model_name="strong-model",
    )

    assert orchestrator.model_name == "legacy-model"
    assert orchestrator.retrieval.model_name == "legacy-model"
    assert orchestrator.trace.model_name == "legacy-model"
    assert orchestrator.verification.model_name == "strong-model"


@pytest.mark.parametrize("slot", ["orchestrator", "retrieval", "trace", "verification"])
def test_security_agent_resolves_slot_from_config_field(monkeypatch, tmp_path, slot):
    """Per-subagent fields on ``SecurityAgentConfig`` must propagate to
    ``_resolve_subagent_model_name`` and onward to the actual subagent.
    """
    from minisweagent.agents.security import SecurityAgent

    main_model = DeterministicModel(outputs=[], model_name="openai/gpt-5.4-nano")
    env = LocalEnvironment(cwd=str(tmp_path))
    agent_kwargs = {f"{slot}_model": f"override-{slot}"}
    agent = SecurityAgent(
        main_model,
        env,
        system_template="sys",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
        **agent_kwargs,
    )

    assert agent._resolve_subagent_model_name(slot) == f"override-{slot}"
    # Other slots should still report the main model (no leakage).
    for other in ("orchestrator", "retrieval", "trace", "verification"):
        if other == slot:
            continue
        assert agent._resolve_subagent_model_name(other) == "openai/gpt-5.4-nano"


def test_security_agent_per_slot_env_overrides(monkeypatch, tmp_path):
    """``MSWEA_<SLOT>_MODEL`` env vars should override the main model for
    that slot only.  Combined with explicit config fields they let
    operators tune cost/quality per subagent without code changes.
    """
    from minisweagent.agents.security import SecurityAgent

    monkeypatch.setenv("MSWEA_ORCHESTRATOR_MODEL", "env-orch")
    monkeypatch.setenv("MSWEA_VERIFICATION_MODEL", "env-verify")
    main_model = DeterministicModel(outputs=[], model_name="openai/gpt-5.4-nano")
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="sys",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )

    assert agent._orchestrator_model_name == "env-orch"
    assert agent._verification_model_name == "env-verify"
    # Slots without an env override fall back to the main agent model.
    assert agent._retrieval_model_name == "openai/gpt-5.4-nano"
    assert agent._trace_model_name == "openai/gpt-5.4-nano"
    # The orchestrator instance must reflect the routed slots.
    assert agent.security_orchestrator.retrieval.model_name == "openai/gpt-5.4-nano"
    assert agent.security_orchestrator.trace.model_name == "openai/gpt-5.4-nano"
    assert agent.security_orchestrator.verification.model_name == "env-verify"
    assert agent.security_orchestrator.model_name == "env-orch"


def test_explicit_slot_field_beats_security_model(monkeypatch, tmp_path):
    """``security_model`` is the legacy coarse fallback; an explicit
    per-slot field must win over it so per-slot tuning is possible
    without unsetting the legacy field first.
    """
    from minisweagent.agents.security import SecurityAgent

    main_model = DeterministicModel(outputs=[], model_name="openai/gpt-5.4-nano")
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="sys",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
        security_model="legacy-shared",
        verification_model="explicit-verify",
    )

    assert agent._verification_model_name == "explicit-verify"
    # Slots without explicit fields fall back to security_model.
    assert agent._orchestrator_model_name == "legacy-shared"
    assert agent._retrieval_model_name == "legacy-shared"
    assert agent._trace_model_name == "legacy-shared"


def test_resolve_subagent_model_name_rejects_unknown_slots(tmp_path):
    """Defensive: pass an unknown slot, get a ``ValueError``.  This
    catches typos before they silently route to the wrong subagent.
    """
    from minisweagent.agents.security import SecurityAgent

    main_model = DeterministicModel(outputs=[], model_name="openai/gpt-5.4-nano")
    env = LocalEnvironment(cwd=str(tmp_path))
    agent = SecurityAgent(
        main_model,
        env,
        system_template="sys",
        instance_template="{{security_report_summary}}",
        mode="yolo",
        confirm_exit=False,
        fixer_verify_before_submit=False,
    )

    with pytest.raises(ValueError):
        agent._resolve_subagent_model_name("fixer")  # not one of the four slots
