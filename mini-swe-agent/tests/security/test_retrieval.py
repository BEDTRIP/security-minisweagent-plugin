import asyncio
import json

from minisweagent.security.models import SecurityEvidence, SecurityFinding, SecuritySubagentResult, TaskIntent
from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.retrieval import RetrievalSubagent
from minisweagent.security.agent_tools.retrieval_tools import make_retrieval_tools


def test_retrieval_subagent_correlates_sast_and_rag(monkeypatch, tmp_path):
    """RetrievalSubagent fallback path correlates SAST alerts with RAG hits correctly."""

    async def fake_search_with_adapters(query, project_root, **kwargs):
        return [
            SecurityEvidence(
                source="heuristic",
                kind="chunk",
                summary=f"match for {query}",
                file_path="app.py",
                symbol="run_query",
                line_start=12,
                line_end=18,
                score=9.0,
                tags=["sql_construction", "source", "sink"],
            )
        ]

    def fake_runner_run(self, project_root):
        return SecuritySubagentResult(
            subagent="sast",
            finding_candidates=[
                SecurityFinding(
                    tool="semgrep",
                    rule_id="python.sql.injection",
                    title="Potential SQL injection",
                    confidence=0.8,
                    file_path="app.py",
                    line=13,
                    tags=["sql_construction", "sink"],
                )
            ],
        )

    # Patch inside the backend module (where the imports now live).
    monkeypatch.setattr(
        "minisweagent.security.backends.retrieval_backend.search_with_adapters",
        fake_search_with_adapters,
    )
    monkeypatch.setattr(
        "minisweagent.security.backends.retrieval_backend.SecuritySASTRunner.run",
        fake_runner_run,
    )

    result = asyncio.run(
        RetrievalSubagent(retrieval_limit=4).run(
            task="find sql injection",
            intent=TaskIntent(
                vulnerability_family="sqli",
                preferred_tags=["sql_construction"],
                enabled_sast_tools=["semgrep"],
                query_expansions=["raw sql query"],
            ),
            project_root=tmp_path,
        )
    )

    assert result.top_locations
    assert result.top_locations[0].file_path == "app.py"
    assert "sast_alert_match" in result.top_locations[0].source_signals


def test_retrieval_backend_select_tools_keeps_native_cve_empty():
    backend = RetrievalBackend()
    intent = TaskIntent(vulnerability_family="native_cve", enabled_sast_tools=[])

    assert backend.select_tools(intent) == []


def test_retrieval_run_sast_rejects_tool_not_enabled_for_native_cve(tmp_path):
    backend = RetrievalBackend()
    intent = TaskIntent(vulnerability_family="native_cve", enabled_sast_tools=[])
    tools = make_retrieval_tools(
        backend=backend,
        project_root=tmp_path,
        task="trace native crash",
        intent=intent,
        followup_constraints=[],
        previous_alerts=[],
        gathered_alerts=[],
        gathered_hits=[],
    )
    tool_map = {schema["function"]["name"]: handler for schema, handler in tools}

    result = json.loads(asyncio.run(tool_map["run_sast"]("bandit")))

    assert result["skipped"] is True
    assert result["reason"] == "tool_not_enabled_for_intent"
    assert result["allowed_tools"] == []


def test_retrieval_search_similar_requires_function_name(tmp_path):
    backend = RetrievalBackend()
    tools = make_retrieval_tools(
        backend=backend,
        project_root=tmp_path,
        task="trace native crash",
        intent=TaskIntent(vulnerability_family="native_cve"),
        followup_constraints=[],
        previous_alerts=[],
        gathered_alerts=[],
        gathered_hits=[],
    )
    tool_map = {schema["function"]["name"]: handler for schema, handler in tools}

    result = json.loads(asyncio.run(tool_map["search_similar"]("src/njs_vmcode.c")))

    assert result["skipped"] is True
    assert result["reason"] == "function_name_required"
    assert result["found"] == 0


def test_retrieval_search_similar_reports_backend_degradation(tmp_path):
    backend = RetrievalBackend()
    degradation_notices = []

    class FakeClient:
        def __init__(self, project_root):
            self.project_root = project_root

        async def search_similar(self, **kwargs):
            return []

        def get_last_operation_status(self, op_name):
            return {
                "backend": "mvs",
                "operation": op_name,
                "ok": False,
                "status": "error",
                "error": "Similar search failed: engine unavailable",
                "error_kind": "command_failed",
                "fallback_used": False,
            }

    backend._mvs_client = FakeClient(tmp_path)
    tools = make_retrieval_tools(
        backend=backend,
        project_root=tmp_path,
        task="trace native crash",
        intent=TaskIntent(vulnerability_family="native_cve"),
        followup_constraints=[],
        previous_alerts=[],
        gathered_alerts=[],
        gathered_hits=[],
        degradation_notices=degradation_notices,
    )
    tool_map = {schema["function"]["name"]: handler for schema, handler in tools}

    result = json.loads(
        asyncio.run(
            tool_map["search_similar"](
                "src/njs_vmcode.c",
                "njs_vmcode_interpreter",
            )
        )
    )

    assert result["degraded_backend"] is True
    assert result["backend_status"]["operation"] == "search_similar"
    assert degradation_notices[0]["backend"] == "mvs"


def test_retrieval_search_hybrid_reports_backend_degradation(tmp_path):
    backend = RetrievalBackend()
    degradation_notices = []
    fallback_hit = SecurityEvidence(source="heuristic", kind="chunk", summary="fallback hit", file_path="app.py", score=1.0)

    class FakeClient:
        def __init__(self, project_root):
            self.project_root = project_root

        def get_last_operation_status(self, op_name):
            return {
                "backend": "mvs",
                "operation": op_name,
                "ok": False,
                "status": "timeout",
                "error": "timed out after 30 seconds",
                "error_kind": "timeout",
                "fallback_used": False,
            }

    backend._mvs_client = FakeClient(tmp_path)

    async def fake_search_hybrid(query, project_root, **kw):
        return []

    async def fake_retrieval_query(query, project_root, **kw):
        return [fallback_hit]

    backend.search_hybrid = fake_search_hybrid
    backend.run_retrieval_query = fake_retrieval_query

    tools = make_retrieval_tools(
        backend=backend,
        project_root=tmp_path,
        task="find sql injection",
        intent=TaskIntent(vulnerability_family="sqli"),
        followup_constraints=[],
        previous_alerts=[],
        gathered_alerts=[],
        gathered_hits=[],
        degradation_notices=degradation_notices,
    )
    tool_map = {schema["function"]["name"]: handler for schema, handler in tools}

    result = json.loads(asyncio.run(tool_map["search_hybrid"]("sql injection")))

    assert result["degraded_backend"] is True
    assert result["backend_status"]["operation"] == "search_code"
    assert result["backend_status"]["error_kind"] == "timeout"
    assert degradation_notices[0]["operation"] == "search_code"
