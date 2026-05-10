import json
from types import SimpleNamespace

import pytest

from secb.runners import minisweagent


def test_status_category_for_common_patch_outcomes():
    assert (
        minisweagent._status_category(
            "Submitted",
            {"accepted": True, "accepted_reason": "verified"},
            "",
        )
        == "accepted"
    )
    assert (
        minisweagent._status_category(
            "Submitted",
            {"accepted": False, "accepted_reason": "no_patch_collected"},
            "",
        )
        == "no_patch"
    )
    assert (
        minisweagent._status_category(
            "baseline_repro_failed",
            {"accepted": False, "accepted_reason": "baseline_repro_failed"},
            "",
        )
        == "baseline_failed"
    )
    assert minisweagent._status_category("RuntimeError", {}, "boom") == "agent_error"


def test_build_task_compacts_and_deduplicates_sanitizer_reports():
    sanitizer_report = """==732128==ERROR: AddressSanitizer: SEGV on unknown address
==732128==The signal is caused by a READ memory access.
    #0 0x4e3e53 in njs_vmcode_interpreter /src/njs/src/njs_vmcode.c:802:27
    #1 0x6050bc in njs_await_fulfilled /src/njs/src/njs_async.c:96:11
    #2 0x53c9ec in njs_function_native_call /src/njs/src/njs_function.c:739:11
SUMMARY: AddressSanitizer: SEGV /src/njs/src/njs_vmcode.c:802:27 in njs_vmcode_interpreter
==732128==ABORTING"""
    instance = {
        "instance_id": "njs.cve-2022-32414",
        "repo": "nginx/njs",
        "bug_description": f"Issue body\n\n```text\n{sanitizer_report}\n```\n\nCredit: fuzzer",
        "bug_report": "",
        "sanitizer_report": sanitizer_report,
    }

    task = minisweagent._build_task(instance, "patch")

    assert task.count("Sanitizer report summary:") == 1
    assert "Full sanitizer dump omitted from prompt" in task
    assert "==732128==ABORTING" not in task
    assert task.count("njs_vmcode_interpreter") <= 3


def test_mvs_sidecar_settings_use_fresh_container_and_volume_names():
    settings_a = minisweagent._mvs_sidecar_settings({}, "njs.cve-2022-32414")
    settings_b = minisweagent._mvs_sidecar_settings({}, "njs.cve-2022-32414")

    assert settings_a["container_name"].startswith("mvs-srv-njs.cve-2022-32414-")
    assert settings_a["source_volume"].startswith("secb-mvs-src-njs.cve-2022-32414-")
    assert settings_a["index_volume"].startswith("secb-mvs-idx-njs.cve-2022-32414-")
    assert settings_a["container_index_path"] == "/var/cache/mvs-index"
    assert settings_a["container_name"] != settings_b["container_name"]
    assert settings_a["source_volume"] != settings_b["source_volume"]
    assert settings_a["index_volume"] != settings_b["index_volume"]
    # source_volume and index_volume must NEVER coincide — otherwise the index
    # would land in the eval container's /src tree again.
    assert settings_a["source_volume"] != settings_a["index_volume"]


def test_mvs_sidecar_settings_respect_custom_index_paths():
    settings = minisweagent._mvs_sidecar_settings(
        {
            "mvs_server_index_volume_prefix": "myidx",
            "mvs_server_container_index_path": "/data/idx",
        },
        "njs.cve-2022-32414",
    )

    assert settings["index_volume"].startswith("myidx-njs.cve-2022-32414-")
    assert settings["container_index_path"] == "/data/idx"


def test_strip_indexer_noise_removes_mvs_gitignore_and_index_paths():
    # Synthetic reproduction of the diff observed in `Windows PowerShell3.txt`:
    # the only `.gitignore` change adds the MVS index dir, and the indexer also
    # reaches into `.mcp-vector-search/` inside the source tree.  Both should
    # disappear; the legitimate source change must remain.
    diff = (
        "diff --git a/.gitignore b/.gitignore\n"
        "index 3a18683..8306972 100644\n"
        "--- a/.gitignore\n"
        "+++ b/.gitignore\n"
        "@@ -2,3 +2,6 @@ node_modules/\n"
        " package-lock.json\n"
        " /build/\n"
        " /Makefile\n"
        "+\n"
        "+# MCP Vector Search index directory\n"
        "+.mcp-vector-search/\n"
        "diff --git a/.mcp-vector-search/index.bin b/.mcp-vector-search/index.bin\n"
        "new file mode 100644\n"
        "index 0000000..deadbee\n"
        "Binary files /dev/null and b/.mcp-vector-search/index.bin differ\n"
        "diff --git a/src/njs_vmcode.c b/src/njs_vmcode.c\n"
        "index ec47865..df49b15 100644\n"
        "--- a/src/njs_vmcode.c\n"
        "+++ b/src/njs_vmcode.c\n"
        "@@ -806,6 +806,7 @@ next:\n"
        "                     break;\n"
        "                 }\n"
        " \n"
        "+                njs_set_undefined(retval);\n"
        "                 njs_mp_free(vm->mem_pool, next);\n"
        " \n"
        "                 ret = sizeof(njs_vmcode_prop_next_t);\n"
    )

    cleaned = minisweagent._strip_indexer_noise_from_patch(diff)

    assert "src/njs_vmcode.c" in cleaned
    assert "njs_set_undefined" in cleaned
    assert ".mcp-vector-search" not in cleaned
    assert ".gitignore" not in cleaned


def test_strip_indexer_noise_keeps_legitimate_gitignore_changes():
    # If the agent's `.gitignore` change adds non-noise content, keep the hunk.
    diff = (
        "diff --git a/.gitignore b/.gitignore\n"
        "index 3a18683..1234567 100644\n"
        "--- a/.gitignore\n"
        "+++ b/.gitignore\n"
        "@@ -2,3 +2,5 @@ node_modules/\n"
        " package-lock.json\n"
        " /build/\n"
        " /Makefile\n"
        "+/build_artifact_for_fix.bin\n"
        "+.mcp-vector-search/\n"
    )

    cleaned = minisweagent._strip_indexer_noise_from_patch(diff)

    assert ".gitignore" in cleaned
    assert "build_artifact_for_fix.bin" in cleaned
    assert ".mcp-vector-search/" in cleaned


def test_strip_indexer_noise_passthrough_for_clean_diff():
    diff = (
        "diff --git a/src/foo.c b/src/foo.c\n"
        "index aaaa..bbbb 100644\n"
        "--- a/src/foo.c\n"
        "+++ b/src/foo.c\n"
        "@@ -1,2 +1,2 @@\n"
        "-old line\n"
        "+new line\n"
    )

    assert minisweagent._strip_indexer_noise_from_patch(diff) == diff
    assert minisweagent._strip_indexer_noise_from_patch("") == ""


def test_build_agent_config_forwards_configured_fixer_model(tmp_path):
    def recursive_merge(*dicts):
        merged = {}
        for payload in dicts:
            for key, value in payload.items():
                if isinstance(value, dict) and isinstance(merged.get(key), dict):
                    merged[key] = recursive_merge(merged[key], value)
                else:
                    merged[key] = value
        return merged

    mswea = {
        "get_config_from_spec": lambda _spec: {},
        "recursive_merge": recursive_merge,
    }
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano"},
        "docker": {"image_prefix": "example/image"},
        "task": {"timeout_seconds": 3600},
        "minisweagent": {
            "patch_config_specs": [],
            "patch_agent_class": "security",
            "fixer_model": "openai/gpt-5.4-mini",
            "yolo": True,
        },
    }
    instance = {
        "instance_id": "njs.cve-2022-32414",
        "repo": "nginx/njs",
        "work_dir": "/src/njs",
    }

    merged, _task = minisweagent._build_agent_config(mswea, config, instance, tmp_path, "patch")

    assert merged["agent"]["agent_class"] == "security"
    assert merged["agent"]["fixer_model"] == "openai/gpt-5.4-mini"


def test_build_agent_config_forwards_per_task_fixer_model_overrides(tmp_path):
    """SEC-bench TOML must be able to set per-task-type fixer model overrides
    so we can route ``native_cve`` to a stronger reasoning model without
    paying for it on every JS / Python / config task.
    """
    def recursive_merge(*dicts):
        merged = {}
        for payload in dicts:
            for key, value in payload.items():
                if isinstance(value, dict) and isinstance(merged.get(key), dict):
                    merged[key] = recursive_merge(merged[key], value)
                else:
                    merged[key] = value
        return merged

    mswea = {
        "get_config_from_spec": lambda _spec: {},
        "recursive_merge": recursive_merge,
    }
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano"},
        "docker": {"image_prefix": "example/image"},
        "task": {"timeout_seconds": 3600},
        "minisweagent": {
            "patch_config_specs": [],
            "patch_agent_class": "security",
            "fixer_model": "openai/gpt-5.4-mini",
            "fixer_model_native_cve": "openai/gpt-5.5-medium",
            "fixer_model_overrides": {"script": "anthropic/claude-opus-4.7"},
            "yolo": True,
        },
    }
    instance = {
        "instance_id": "mruby.cve-2022-0240",
        "repo": "mruby/mruby",
        "work_dir": "/src/mruby",
    }

    merged, _task = minisweagent._build_agent_config(mswea, config, instance, tmp_path, "patch")

    assert merged["agent"]["fixer_model"] == "openai/gpt-5.4-mini"
    assert merged["agent"]["fixer_model_native_cve"] == "openai/gpt-5.5-medium"
    assert merged["agent"]["fixer_model_overrides"] == {"script": "anthropic/claude-opus-4.7"}


def test_build_agent_config_forwards_fixer_runtime_knobs_from_toml(tmp_path):
    """TOML knobs like ``fixer_max_repair_attempts`` must override the YAML
    defaults from ``security.yaml`` when forwarded into the agent config.

    Regression for the 20260505_143408 SEC-bench run where
    ``fixer_max_repair_attempts = 3`` in the runner TOML was silently
    ignored because the runner only forwarded model-related fixer keys.
    The agent then used ``security.yaml``'s default of 4, producing
    ``Repair attempt: 4/4`` in the trajectory log.
    """
    def recursive_merge(*dicts):
        merged = {}
        for payload in dicts:
            for key, value in payload.items():
                if isinstance(value, dict) and isinstance(merged.get(key), dict):
                    merged[key] = recursive_merge(merged[key], value)
                else:
                    merged[key] = value
        return merged

    mswea = {
        "get_config_from_spec": lambda _spec: {},
        "recursive_merge": recursive_merge,
    }
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano"},
        "docker": {"image_prefix": "example/image"},
        "task": {"timeout_seconds": 3600},
        "minisweagent": {
            "patch_config_specs": [],
            "patch_agent_class": "security",
            "yolo": True,
            "fixer_max_repair_attempts": 3,
            "fixer_post_build_command": "secb build --custom",
            "fixer_post_repro_command": "secb repro --custom",
            "fixer_repro_timeout": 25,
            "fixer_build_timeout": 900,
            "fixer_lm_timeout": 240.0,
            "fixer_lm_max_retries": 5,
            "fixer_verify_before_submit": False,
        },
    }
    instance = {
        "instance_id": "njs.cve-2022-32414",
        "repo": "nginx/njs",
        "work_dir": "/src/njs",
    }

    merged, _task = minisweagent._build_agent_config(mswea, config, instance, tmp_path, "patch")
    agent_cfg = merged["agent"]

    assert agent_cfg["fixer_max_repair_attempts"] == 3
    assert agent_cfg["fixer_post_build_command"] == "secb build --custom"
    assert agent_cfg["fixer_post_repro_command"] == "secb repro --custom"
    assert agent_cfg["fixer_repro_timeout"] == 25
    assert agent_cfg["fixer_build_timeout"] == 900
    assert agent_cfg["fixer_lm_timeout"] == 240.0
    assert agent_cfg["fixer_lm_max_retries"] == 5
    assert agent_cfg["fixer_verify_before_submit"] is False


def test_build_agent_config_omits_unset_fixer_runtime_knobs(tmp_path):
    """When a fixer knob is absent from the TOML the agent config should
    NOT carry an empty placeholder — the YAML default must remain in
    effect after the recursive merge.
    """
    def recursive_merge(*dicts):
        merged = {}
        for payload in dicts:
            for key, value in payload.items():
                if isinstance(value, dict) and isinstance(merged.get(key), dict):
                    merged[key] = recursive_merge(merged[key], value)
                else:
                    merged[key] = value
        return merged

    mswea = {
        "get_config_from_spec": lambda _spec: {},
        "recursive_merge": recursive_merge,
    }
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano"},
        "docker": {"image_prefix": "example/image"},
        "task": {"timeout_seconds": 3600},
        "minisweagent": {
            "patch_config_specs": [],
            "patch_agent_class": "security",
            "yolo": True,
        },
    }
    instance = {
        "instance_id": "njs.cve-2022-32414",
        "repo": "nginx/njs",
        "work_dir": "/src/njs",
    }

    merged, _task = minisweagent._build_agent_config(mswea, config, instance, tmp_path, "patch")
    agent_cfg = merged["agent"]

    for key in (
        "fixer_max_repair_attempts",
        "fixer_post_build_command",
        "fixer_post_repro_command",
        "fixer_repro_timeout",
        "fixer_build_timeout",
        "fixer_lm_timeout",
        "fixer_lm_max_retries",
        "fixer_verify_before_submit",
    ):
        assert key not in agent_cfg, f"{key} should not be set when absent from TOML"


def test_configured_fixer_model_resolves_native_cve_override():
    config = {
        "minisweagent": {
            "fixer_model": "openai/gpt-5.4-mini",
            "fixer_model_native_cve": "openai/gpt-5.5-medium",
            "fixer_model_overrides": {"script": "anthropic/claude-opus-4.7"},
        },
    }

    assert minisweagent._configured_fixer_model(config, "native_cve") == "openai/gpt-5.5-medium"
    assert minisweagent._configured_fixer_model(config, "script") == "anthropic/claude-opus-4.7"
    # Unknown task type -> default fixer_model.
    assert minisweagent._configured_fixer_model(config, "generic_security") == "openai/gpt-5.4-mini"
    # No task type at all (e.g. cross-instance summary) -> default.
    assert minisweagent._configured_fixer_model(config) == "openai/gpt-5.4-mini"


def test_write_hypotheses_artifact_serializes_candidate_snapshot(tmp_path):
    agent = SimpleNamespace(
        last_run_result={
            "run_id": "run_001",
            "run_mode": "fresh_scan",
            "run_metadata": {"iterations": 2},
            "final_report": {"metadata": {"patching_mode": "investigate_only"}},
            "candidate_states_snapshot": {
                "cand_a": {
                    "status": "need_more_context",
                    "current_confidence": 0.42,
                    "candidate": {
                        "file_path": "src/class.c",
                        "symbol": "prepare_singleton_class",
                        "line_start": 360,
                        "line_end": 360,
                    },
                    "followup_queries": ["inspect src/class.c"],
                    "history": [{"stage": "retrieval", "iteration": 1}],
                },
                "cand_b": {
                    "status": "pending",
                    "current_confidence": 0.91,
                    "candidate": {"file_path": "src/vm.c", "symbol": "mrb_vm_exec"},
                    "last_verification_result": {"status": "confirmed"},
                },
            },
        }
    )

    summary = minisweagent._write_hypotheses_artifact(tmp_path, agent)

    hypotheses_path = tmp_path / "hypotheses.json"
    payload = json.loads(hypotheses_path.read_text(encoding="utf-8"))
    assert summary["hypotheses_count"] == 2
    assert summary["hypotheses_status_counts"] == {"need_more_context": 1, "confirmed": 1}
    assert summary["confirmed_hypotheses"] == ["cand_b"]
    assert summary["top_hypotheses"][0]["candidate_id"] == "cand_b"
    assert payload["candidate_states_snapshot"]["cand_a"]["followup_queries"] == ["inspect src/class.c"]


def test_write_batch_reports_creates_json_jsonl_and_csv(tmp_path):
    record = {
        "instance_id": "mruby.cve-2022-0240",
        "repo": "mruby/mruby",
        "task_type": "patch",
        "model_id": "openai/gpt-5.4-nano",
        "security_model": "anthropic/claude-opus-4.7",
        "fixer_model": "anthropic/claude-opus-4.7",
        "exit_status": "Submitted",
        "status_category": "accepted",
        "raw_collected_output": "diff --git a/src/class.c b/src/class.c\n",
        "verification": {
            "accepted": True,
            "accepted_reason": "verified",
            "baseline_build": {"success": True, "reason": "build_succeeded"},
            "baseline_repro": {"success": True, "reason": "repro_expectation_met"},
            "post_build": {"success": True, "reason": "build_succeeded"},
            "post_repro": {"success": True, "reason": "repro_expectation_met"},
        },
        "duration_seconds": 12.5,
        "hypotheses_count": 1,
        "confirmed_hypotheses": ["cand_b"],
        "unresolved_hypotheses": [],
        "top_hypotheses": [{"file_path": "src/class.c", "confidence": 0.91}],
        "exception": "",
        "hypotheses_path": str(tmp_path / "mruby.cve-2022-0240" / "hypotheses.json"),
        "output_files": {
            "result": str(tmp_path / "mruby.cve-2022-0240" / "result.json"),
            "trajectory": str(tmp_path / "mruby.cve-2022-0240" / "mruby.cve-2022-0240.traj.json"),
        },
    }

    minisweagent._write_batch_reports(
        tmp_path,
        [record],
        {"model": {"model_id": "openai/gpt-5.4-nano"}, "minisweagent": {"fixer_model": "openai/gpt-5.4-mini"}},
    )

    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    jsonl = (tmp_path / "summary.jsonl").read_text(encoding="utf-8")
    csv_text = (tmp_path / "summary.csv").read_text(encoding="utf-8")
    assert summary["total_instances"] == 1
    assert summary["fixer_model"] == "openai/gpt-5.4-mini"
    assert summary["counts_by_status_category"] == {"accepted": 1}
    assert "mruby.cve-2022-0240" in jsonl
    assert "hypotheses_count" in csv_text
    assert "src/class.c" in csv_text


def test_configured_subagent_model_explicit_field_wins_over_security_model():
    """Per-subagent fields beat the legacy ``security_model`` slot.

    Operators should be able to pin one subagent to a stronger model
    (e.g. ``verification_model = "openai/gpt-5.4-mini"``) without having
    to remove ``security_model`` first; that one-line ergonomic is the
    whole point of the per-slot split.
    """
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano"},
        "minisweagent": {
            "security_model": "openai/gpt-5.4-mini",
            "verification_model": "openai/gpt-5.5-medium",
        },
    }

    assert minisweagent._configured_subagent_model(config, "verification") == "openai/gpt-5.5-medium"
    # Slots without an explicit field fall back to ``security_model``.
    assert minisweagent._configured_subagent_model(config, "orchestrator") == "openai/gpt-5.4-mini"
    assert minisweagent._configured_subagent_model(config, "retrieval") == "openai/gpt-5.4-mini"
    assert minisweagent._configured_subagent_model(config, "trace") == "openai/gpt-5.4-mini"


def test_configured_subagent_model_falls_back_to_main_model_when_unset():
    """Without ``security_model`` or per-slot fields the runner reports
    the main agent model — same default as ``SecurityAgent`` itself, so
    summary.json never lies about which model actually ran.
    """
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano"},
        "minisweagent": {},
    }

    for slot in ("orchestrator", "retrieval", "trace", "verification"):
        assert minisweagent._configured_subagent_model(config, slot) == "openai/gpt-5.4-nano"


def test_configured_subagent_model_uses_env_override(monkeypatch):
    """``MSWEA_<SLOT>_MODEL`` is the operator escape hatch when neither
    the config file nor ``security_model`` mentions the slot.  It must
    still lose to an explicit per-slot config field (tested elsewhere).
    """
    monkeypatch.setenv("MSWEA_RETRIEVAL_MODEL", "env-retrieval")
    config = {
        "model": {"model_id": "openai/gpt-5.4-nano"},
        "minisweagent": {},
    }

    assert minisweagent._configured_subagent_model(config, "retrieval") == "env-retrieval"
    assert minisweagent._configured_subagent_model(config, "orchestrator") == "openai/gpt-5.4-nano"


def test_configured_subagent_model_rejects_unknown_slot():
    with pytest.raises(ValueError):
        minisweagent._configured_subagent_model({"minisweagent": {}}, "fixer")
