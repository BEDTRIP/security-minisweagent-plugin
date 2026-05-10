import importlib.util
import json
from pathlib import Path


def _load_runner_module():
    runner_path = Path(__file__).resolve().parents[3] / "SEC-bench" / "secb" / "runners" / "minisweagent.py"
    spec = importlib.util.spec_from_file_location("secb_runner_minisweagent", runner_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_patch_repro_check_matches_evaluator_semantics():
    module = _load_runner_module()

    class FakeEnv:
        def execute(self, payload, cwd, timeout):
            return {
                "returncode": 1,
                "output": "AddressSanitizer:DEADLYSIGNAL\n==1==ERROR: AddressSanitizer: SEGV\n==1==ABORTING",
            }

    result = module._run_patch_repro_check(
        FakeEnv(),
        "/src/demo",
        command="secb repro",
        timeout=10,
        expect_sanitizer=True,
    )

    assert result["success"] is True
    assert result["sanitizer_found"] is True


def test_patch_repro_check_rejects_post_fix_nonzero_exit_without_sanitizer():
    module = _load_runner_module()

    class FakeEnv:
        def execute(self, payload, cwd, timeout):
            return {
                "returncode": 1,
                "output": "InternalError: invalid state\n",
            }

    result = module._run_patch_repro_check(
        FakeEnv(),
        "/src/demo",
        command="secb repro",
        timeout=10,
        expect_sanitizer=False,
    )

    assert result["success"] is False
    assert result["sanitizer_found"] is False
    assert result["nonzero_exit"] is True
    assert result["reason"] == "post_fix_repro_nonzero_exit"


def test_process_instance_rejects_patch_when_post_fix_repro_still_fails(tmp_path):
    module = _load_runner_module()
    output_dir = tmp_path / "results"
    output_dir.mkdir()

    class FakeEnv:
        def __init__(self):
            self.repro_calls = 0

        def execute(self, payload, cwd, timeout):
            command = payload["command"]
            if command.startswith("timeout 10 secb repro"):
                self.repro_calls += 1
                return {
                    "returncode": 1,
                    "output": "AddressSanitizer:DEADLYSIGNAL\n==1==ERROR: AddressSanitizer: SEGV\n==1==ABORTING",
                }
            if command == "secb build":
                return {"returncode": 0, "output": "build ok"}
            if command == "git diff --binary":
                return {"returncode": 0, "output": "diff --git a/src/file.c b/src/file.c\n"}
            return {"returncode": 0, "output": ""}

    class FakeAgent:
        def run(self, task):
            return {"exit_status": "submitted", "submission": "done"}

        def save(self, path, payload):
            Path(path).write_text(json.dumps(payload), encoding="utf-8")

    config = {
        "model": {"model_id": "test-model"},
        "docker": {"image_prefix": "example", "run_kwargs": {}},
        "task": {"type": "patch", "timeout_seconds": 60},
        "minisweagent": {
            "patch_verification_enabled": True,
            "patch_pre_build_command": "secb build",
            "patch_pre_repro_command": "secb repro",
            "patch_post_build_command": "secb build",
            "patch_post_repro_command": "secb repro",
            "patch_repro_timeout": 10,
            "patch_build_timeout": 60,
            "patch_require_baseline_repro": True,
            "patch_require_post_fix_clean_repro": True,
        },
    }
    instance = {"instance_id": "demo", "work_dir": "/src/demo", "repo": "demo/repo"}
    fake_env = FakeEnv()
    mswea = {
        "get_config_from_spec": lambda spec: {},
        "recursive_merge": lambda *items: {
            "agent": items[-1]["agent"],
            "environment": items[-1]["environment"],
            "model": items[-1]["model"],
        },
        "get_model": lambda config: object(),
        "get_environment": lambda config, default_type="docker": fake_env,
        "get_agent": lambda model, env, cfg, default_type="interactive": FakeAgent(),
    }

    module._process_instance(
        instance,
        config=config,
        output_dir=output_dir,
        mswea=mswea,
    )

    result = json.loads((output_dir / "demo" / "result.json").read_text(encoding="utf-8"))
    assert result["raw_collected_output"].startswith("diff --git")
    # The patch diff is intentionally preserved even when post-fix repro fails,
    # so the rejection reason is recorded but the original diff stays available
    # for downstream review.  See `_process_instance` patch-collection branch.
    assert result["collected_output"].startswith("diff --git")
    assert result["verification"]["baseline_build"]["success"] is True
    assert result["verification"]["baseline_repro"]["success"] is True
    assert result["verification"]["post_build"]["success"] is True
    assert result["verification"]["post_repro"]["success"] is False
    assert result["verification"]["accepted"] is False
    assert result["verification"]["accepted_reason"] == "post_fix_repro_failed"


def test_process_instance_rejects_patch_when_post_fix_repro_exits_nonzero_without_sanitizer(tmp_path):
    module = _load_runner_module()
    output_dir = tmp_path / "results"
    output_dir.mkdir()

    class FakeEnv:
        def __init__(self):
            self.repro_calls = 0

        def execute(self, payload, cwd, timeout):
            command = payload["command"]
            if command.startswith("timeout 10 secb repro"):
                self.repro_calls += 1
                if self.repro_calls == 1:
                    return {
                        "returncode": 1,
                        "output": "AddressSanitizer:DEADLYSIGNAL\n==1==ERROR: AddressSanitizer: SEGV\n==1==ABORTING",
                    }
                return {
                    "returncode": 1,
                    "output": "InternalError: invalid state\n",
                }
            if command == "secb build":
                return {"returncode": 0, "output": "build ok"}
            if command == "git diff --binary":
                return {"returncode": 0, "output": "diff --git a/src/file.c b/src/file.c\n"}
            return {"returncode": 0, "output": ""}

    class FakeAgent:
        def run(self, task):
            return {"exit_status": "submitted", "submission": "done"}

        def save(self, path, payload):
            Path(path).write_text(json.dumps(payload), encoding="utf-8")

    config = {
        "model": {"model_id": "test-model"},
        "docker": {"image_prefix": "example", "run_kwargs": {}},
        "task": {"type": "patch", "timeout_seconds": 60},
        "minisweagent": {
            "patch_verification_enabled": True,
            "patch_pre_build_command": "secb build",
            "patch_pre_repro_command": "secb repro",
            "patch_post_build_command": "secb build",
            "patch_post_repro_command": "secb repro",
            "patch_repro_timeout": 10,
            "patch_build_timeout": 60,
            "patch_require_baseline_repro": True,
            "patch_require_post_fix_clean_repro": True,
        },
    }
    instance = {"instance_id": "demo", "work_dir": "/src/demo", "repo": "demo/repo"}
    fake_env = FakeEnv()
    mswea = {
        "get_config_from_spec": lambda spec: {},
        "recursive_merge": lambda *items: {
            "agent": items[-1]["agent"],
            "environment": items[-1]["environment"],
            "model": items[-1]["model"],
        },
        "get_model": lambda config: object(),
        "get_environment": lambda config, default_type="docker": fake_env,
        "get_agent": lambda model, env, cfg, default_type="interactive": FakeAgent(),
    }

    module._process_instance(
        instance,
        config=config,
        output_dir=output_dir,
        mswea=mswea,
    )

    result = json.loads((output_dir / "demo" / "result.json").read_text(encoding="utf-8"))
    assert result["verification"]["post_repro"]["success"] is False
    assert result["verification"]["post_repro"]["reason"] == "post_fix_repro_nonzero_exit"
    assert result["verification"]["accepted"] is False
    assert result["verification"]["accepted_reason"] == "post_fix_repro_failed"
    assert result["verification"]["accepted_reason_detail"] == "post_fix_repro_nonzero_exit"


def test_process_instance_stops_before_agent_when_baseline_build_fails(tmp_path):
    module = _load_runner_module()
    output_dir = tmp_path / "results"
    output_dir.mkdir()

    class FakeEnv:
        def execute(self, payload, cwd, timeout):
            command = payload["command"]
            if command == "secb build":
                return {"returncode": 127, "output": "build failed"}
            if command == "git diff --binary":
                return {"returncode": 0, "output": ""}
            return {"returncode": 0, "output": ""}

    class FakeAgent:
        def run(self, task):
            raise AssertionError("agent should not run when baseline build fails")

        def save(self, path, payload):
            Path(path).write_text(json.dumps(payload), encoding="utf-8")

    config = {
        "model": {"model_id": "test-model"},
        "docker": {"image_prefix": "example", "run_kwargs": {}},
        "task": {"type": "patch", "timeout_seconds": 60},
        "minisweagent": {
            "patch_verification_enabled": True,
            "patch_pre_build_command": "secb build",
            "patch_pre_repro_command": "secb repro",
            "patch_post_build_command": "secb build",
            "patch_post_repro_command": "secb repro",
            "patch_repro_timeout": 10,
            "patch_build_timeout": 60,
            "patch_require_baseline_repro": True,
            "patch_require_post_fix_clean_repro": True,
        },
    }
    instance = {"instance_id": "demo", "work_dir": "/src/demo", "repo": "demo/repo"}
    fake_env = FakeEnv()
    mswea = {
        "get_config_from_spec": lambda spec: {},
        "recursive_merge": lambda *items: {
            "agent": items[-1]["agent"],
            "environment": items[-1]["environment"],
            "model": items[-1]["model"],
        },
        "get_model": lambda config: object(),
        "get_environment": lambda config, default_type="docker": fake_env,
        "get_agent": lambda model, env, cfg, default_type="interactive": FakeAgent(),
    }

    module._process_instance(
        instance,
        config=config,
        output_dir=output_dir,
        mswea=mswea,
    )

    result = json.loads((output_dir / "demo" / "result.json").read_text(encoding="utf-8"))
    assert result["exit_status"] == "baseline_build_failed"
    assert result["verification"]["baseline_build"]["success"] is False
    assert result["verification"]["baseline_repro"]["reason"] == "baseline_repro_skipped_due_to_build_failure"
    assert result["verification"]["accepted_reason"] == "baseline_build_failed"
