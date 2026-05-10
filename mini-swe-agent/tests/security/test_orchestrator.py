import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from minisweagent.security.agent_tools.orchestrator_tools import make_orchestrator_tools
from minisweagent.security.models import (
    CandidateLocation,
    CandidateState,
    IndexStatus,
    RetrievalResult,
    RunRequest,
    SecurityEvidence,
    TaskIntent,
    TraceNode,
    TraceResult,
    VerificationResult,
)
from minisweagent.security.orchestrator import SecurityOrchestrator


def test_orchestrator_runs_single_cycle_and_confirms_candidate(tmp_path):
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(
        file_path="app.py",
        symbol="run_query",
        line_start=10,
        line_end=14,
        confidence=0.82,
        source_signals=["sast_alert_match", "rag_hit_match"],
    )
    retrieval_result = RetrievalResult(
        correlated_candidates=[candidate],
        top_locations=[candidate],
        rag_hits=[
            SecurityEvidence(
                source="heuristic",
                kind="chunk",
                summary="Potential SQL query execution",
                file_path="app.py",
                line_start=10,
                line_end=14,
                score=8.0,
                tags=["sql_construction", "source", "sink"],
            )
        ],
    )
    trace_result = TraceResult(candidate_id="ignored", trace_status="complete", trace_confidence=0.82)
    verification_result = VerificationResult(
        candidate_id="ignored",
        location=candidate,
        status="confirmed",
        confidence=0.93,
        explanation="User input reaches a SQL sink.",
        recommended_fix_patterns=["Use parameterized queries."],
    )
    orchestrator.retrieval.run = AsyncMock(return_value=retrieval_result)
    orchestrator.trace.run = AsyncMock(return_value=trace_result)
    orchestrator.verification.run = AsyncMock(return_value=verification_result)

    result = asyncio.run(
        orchestrator.run(
            RunRequest(
                run_mode="fresh_scan",
                project_root=str(tmp_path),
                task="find sql injection",
                intent=TaskIntent(vulnerability_family="sqli", preferred_tags=["sql_construction"], max_iterations=2),
                max_iterations=2,
                metadata={"index_status": IndexStatus(exists=True, updated=True, indexed_files=1)},
            )
        )
    )

    assert result.final_report.verification_results[0].status == "confirmed"
    assert result.run_metadata["retrieval_pass_count"] == 1
    assert result.run_metadata["trace_pass_count"] == 1
    assert result.run_metadata["verification_pass_count"] == 1


def test_orchestrator_retries_when_verification_requests_more_context(tmp_path):
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(
        file_path="views.py",
        symbol="render_profile",
        line_start=20,
        line_end=28,
        confidence=0.76,
        source_signals=["rag_hit_match"],
    )
    retrieval_result = RetrievalResult(correlated_candidates=[candidate], top_locations=[candidate])
    trace_result = TraceResult(candidate_id="ignored", trace_status="complete", trace_confidence=0.7)
    verification_results = [
        VerificationResult(
            candidate_id="ignored",
            location=candidate,
            status="need_more_context",
            confidence=0.45,
            explanation="Need more source-side context.",
            followup_queries=["where does profile_name originate"],
        ),
        VerificationResult(
            candidate_id="ignored",
            location=candidate,
            status="confirmed",
            confidence=0.88,
            explanation="Confirmed after refined trace.",
        ),
    ]
    orchestrator.retrieval.run = AsyncMock(side_effect=[retrieval_result, retrieval_result])
    orchestrator.trace.run = AsyncMock(return_value=trace_result)
    orchestrator.verification.run = AsyncMock(side_effect=verification_results)

    result = asyncio.run(
        orchestrator.run(
            RunRequest(
                run_mode="fresh_scan",
                project_root=str(tmp_path),
                task="find xss",
                intent=TaskIntent(vulnerability_family="xss", preferred_tags=["source", "sink"], max_iterations=2),
                max_iterations=2,
                metadata={"index_status": IndexStatus(exists=True, updated=True, indexed_files=1)},
            )
        )
    )

    assert result.run_metadata["retrieval_pass_count"] == 2
    assert result.final_report.verification_results[-1].status == "confirmed"


def test_orchestrator_limits_interprocedural_trace_to_top_candidates():
    orchestrator = SecurityOrchestrator()
    candidate_states = {
        "cand_a": CandidateState(candidate=CandidateLocation(file_path="a.py", confidence=0.9), current_confidence=0.9),
        "cand_b": CandidateState(candidate=CandidateLocation(file_path="b.py", confidence=0.7), current_confidence=0.7),
        "cand_c": CandidateState(candidate=CandidateLocation(file_path="c.py", confidence=0.4), current_confidence=0.4),
    }

    assert orchestrator.should_use_interprocedural_trace(
        "cand_a", candidate_states, requested_scope="inter_procedural"
    )
    assert orchestrator.should_use_interprocedural_trace(
        "cand_b", candidate_states, requested_scope="inter_procedural"
    )
    assert not orchestrator.should_use_interprocedural_trace(
        "cand_c", candidate_states, requested_scope="inter_procedural"
    )


def test_apply_candidate_updates_cannot_promote_authoritative_verdict(tmp_path):
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(file_path="app.py", confidence=0.6)
    candidate_states = {
        "cand-1": CandidateState(
            candidate=candidate,
            status="pending",
            current_confidence=0.6,
            last_verification_result=VerificationResult(
                candidate_id="cand-1",
                location=candidate,
                status="need_more_context",
                confidence=0.45,
                explanation="Need a better trace.",
            ),
        )
    }
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="find bug",
        intent=TaskIntent(vulnerability_family="generic_security"),
    )
    tools = make_orchestrator_tools(
        request=request,
        candidate_states=candidate_states,
        retrieval_subagent=AsyncMock(),
        trace_subagent=AsyncMock(),
        verification_subagent=AsyncMock(),
        counters={"iteration": 0, "retrieval": 0, "trace": 0, "verification": 0},
        orchestrator=orchestrator,
    )
    tool_map = {schema["function"]["name"]: fn for schema, fn in tools}

    payload = asyncio.run(
        tool_map["apply_candidate_updates"](
            updates=[{"candidate_id": "cand-1", "status": "confirmed", "current_confidence": 0.99}]
        )
    )

    assert "Cannot set authoritative verdict" in payload
    assert candidate_states["cand-1"].status == "pending"
    assert candidate_states["cand-1"].current_confidence == 0.6


def test_final_report_prefers_last_verification_result_over_state_status(tmp_path):
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(file_path="app.py", confidence=0.6)
    candidate_states = {
        "cand-1": CandidateState(
            candidate=candidate,
            status="confirmed",
            current_confidence=0.6,
            last_verification_result=VerificationResult(
                candidate_id="cand-1",
                location=candidate,
                status="need_more_context",
                confidence=0.45,
                explanation="Trace missing edges.",
            ),
        )
    }
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="find bug",
        intent=TaskIntent(vulnerability_family="generic_security"),
        metadata={"index_status": IndexStatus(exists=True)},
    )

    report = orchestrator._build_final_report(request, candidate_states)

    assert report.suspicious_locations == [candidate]
    assert report.actionable_locations == []
    assert report.unresolved_items == [candidate]
    assert report.remediation_summary == []
    assert report.metadata["allow_patching"] is False
    assert report.metadata["patching_mode"] == "investigate_only"


def test_orchestrator_report_and_stop_reason_include_backend_degradations(tmp_path):
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(file_path="app.py", confidence=0.6)
    trace_result = TraceResult(
        candidate_id="cand-1",
        trace_status="partial",
        trace_confidence=0.4,
        metadata={
            "backend_degradations": [
                {
                    "backend": "joern",
                    "operation": "dataflow_slice",
                    "status": "degraded",
                    "error": "overlay failure",
                    "phase": "query",
                    "error_excerpt": ["Applying default overlays", "ReachingDefPass failed"],
                }
            ]
        },
    )
    candidate_states = {
        "cand-1": CandidateState(
            candidate=candidate,
            status="need_more_context",
            current_confidence=0.6,
            trace_result=trace_result,
            last_verification_result=VerificationResult(
                candidate_id="cand-1",
                location=candidate,
                status="need_more_context",
                confidence=0.45,
                explanation="Trace missing edges.",
            ),
        )
    }
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="find bug",
        intent=TaskIntent(vulnerability_family="generic_security"),
        metadata={
            "index_status": IndexStatus(exists=True),
            "backend_degradations": [
                {
                    "backend": "mvs",
                    "operation": "search_similar",
                    "status": "error",
                    "error": "Similar search failed: ValueError: index missing",
                    "resolved_path": "/src/project/src/app.py",
                    "file_exists": True,
                    "detail": "ValueError: index missing",
                }
            ],
        },
    )

    report = orchestrator._build_final_report(request, candidate_states)
    stop_reason = orchestrator._compose_stop_reason({"stop_reason": "No further useful progress."}, report)

    assert report.metadata["backend_degradation_count"] == 2
    assert any("mvs/search_similar" in item for item in report.metadata["backend_degradation_summaries"])
    assert any("resolved_path=/src/project/src/app.py" in item for item in report.metadata["backend_degradation_summaries"])
    assert any("detail=ValueError: index missing" in item for item in report.metadata["backend_degradation_summaries"])
    assert any("phase=query" in item for item in report.metadata["backend_degradation_summaries"])
    assert report.metadata["blocked_by_backend_degradation"] is True
    assert report.metadata["allow_patching"] is False
    assert report.metadata["patching_mode"] == "investigate_only"
    assert "Backend degradation limited investigation" in stop_reason


def test_orchestrator_rejects_neutral_llm_finish_when_degradation_blocks_conclusion(tmp_path):
    orchestrator = SecurityOrchestrator(model_name="fake-model")
    candidate = CandidateLocation(file_path="app.py", confidence=0.6)
    previous_state = CandidateState(
        candidate=candidate,
        status="need_more_context",
        current_confidence=0.6,
        trace_result=TraceResult(
            candidate_id="cand-1",
            trace_status="partial",
            trace_confidence=0.4,
            metadata={
                "backend_degradations": [
                    {
                        "backend": "joern",
                        "operation": "dataflow_slice",
                        "status": "degraded",
                        "error": "overlay failure",
                    }
                ]
            },
        ),
        last_verification_result=VerificationResult(
            candidate_id="cand-1",
            location=candidate,
            status="need_more_context",
            confidence=0.45,
            explanation="Need more context.",
        ),
    )
    fallback_result = SimpleNamespace(
        run_id="fallback",
        run_metadata={"path": "fallback"},
        final_report=None,
    )

    request = RunRequest(
        run_mode="focused_recheck",
        project_root=str(tmp_path),
        task="recheck native crash",
        intent=TaskIntent(vulnerability_family="native_cve"),
        seed_candidates=["cand-1"],
        previous_run_context={"candidate_states": {"cand-1": previous_state}},
        candidate_scope="seed_only",
        metadata={"index_status": IndexStatus(exists=True)},
    )
    orchestrator._fallback_run = AsyncMock(return_value=fallback_result)

    with patch(
        "minisweagent.security.orchestrator.run_agent_loop",
        AsyncMock(return_value={"stop_reason": "Investigation complete."}),
    ):
        result = asyncio.run(orchestrator.run(request))

    assert result.run_id == "fallback"
    orchestrator._fallback_run.assert_awaited_once()


def test_final_report_prompt_context_separates_actionable_and_unresolved_sections(tmp_path):
    orchestrator = SecurityOrchestrator()
    confirmed_candidate = CandidateLocation(
        file_path="confirmed.py",
        symbol="fixed_sink",
        line_start=12,
        confidence=0.9,
        source_signals=["sast_alert_match"],
    )
    unresolved_candidate = CandidateLocation(
        file_path="investigate.py",
        symbol="maybe_sink",
        line_start=41,
        confidence=0.4,
        source_signals=["rag_hit_match"],
    )
    candidate_states = {
        "cand-confirmed": CandidateState(
            candidate=confirmed_candidate,
            status="confirmed",
            current_confidence=0.9,
            recommended_fix_patterns=["Use explicit validation."],
            last_verification_result=VerificationResult(
                candidate_id="cand-confirmed",
                location=confirmed_candidate,
                status="confirmed",
                confidence=0.9,
                explanation="Confirmed root cause.",
                recommended_fix_patterns=["Use explicit validation."],
            ),
        ),
        "cand-unresolved": CandidateState(
            candidate=unresolved_candidate,
            status="need_more_context",
            current_confidence=0.4,
            last_verification_result=VerificationResult(
                candidate_id="cand-unresolved",
                location=unresolved_candidate,
                status="need_more_context",
                confidence=0.4,
                explanation="Need better trace evidence.",
            ),
        ),
    }
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="find bug",
        intent=TaskIntent(vulnerability_family="generic_security"),
        metadata={
            "index_status": IndexStatus(exists=True),
            "backend_degradations": [
                {
                    "backend": "mvs",
                    "operation": "search_similar",
                    "status": "error",
                    "error": "missing_json_payload",
                }
            ],
        },
    )

    report = orchestrator._build_final_report(request, candidate_states)
    context = report.to_prompt_context()

    assert report.actionable_locations == [confirmed_candidate]
    assert "Confirmed actionable locations" in context
    assert "Unresolved investigation targets" in context
    assert "Backend degradations affecting confidence" in context
    assert "investigate.py:41" in context
    assert "Use explicit validation." in context


def test_final_report_fixer_prompt_reframes_unconfirmed_leads(tmp_path):
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(
        file_path="src/native.c",
        symbol="crash_site",
        line_start=80,
        confidence=0.65,
        source_signals=["sanitizer_crash_anchor", "rag_hit_match"],
    )
    candidate_states = {
        "cand-native": CandidateState(
            candidate=candidate,
            status="need_more_context",
            current_confidence=0.65,
            last_verification_result=VerificationResult(
                candidate_id="cand-native",
                location=candidate,
                status="need_more_context",
                confidence=0.65,
                explanation="source+edge+sink confirmation cannot be satisfied yet",
            ),
        )
    }
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="fix native crash",
        intent=TaskIntent(vulnerability_family="native_cve"),
        metadata={"index_status": IndexStatus(exists=True)},
    )

    report = orchestrator._build_final_report(request, candidate_states)
    default_context = report.to_prompt_context()
    fixer_context = report.to_prompt_context(for_fixer=True)

    assert report.actionable_locations == []
    assert "Do not modify source unless local proof" in default_context
    assert "Treat current candidates as investigative-only" in default_context
    assert "Do not modify source unless local proof" not in fixer_context
    assert "patch the semantic root cause" in fixer_context
    assert "Local validation leads" in fixer_context
    assert "NEED_MORE_CONTEXT" not in fixer_context
    assert "source+edge+sink confirmation" not in fixer_context


def test_final_report_fixer_prompt_warns_when_analysis_degraded(tmp_path):
    """When the investigation backend was degraded (e.g. Joern overlays
    failed for a C / mruby project), the fixer prompt MUST flag the
    degradation and explicitly warn against silent crash-site guards that
    convert sanitizer crashes into downstream language errors. This is the
    failure mode we hit on ``mruby.cve-2022-0240`` and need to harden against.
    """
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(
        file_path="src/class.c",
        symbol="prepare_singleton_class",
        line_start=357,
        confidence=0.6,
        source_signals=["sanitizer_crash_anchor"],
    )
    candidate_states = {
        "cand-mruby": CandidateState(
            candidate=candidate,
            status="need_more_context",
            current_confidence=0.6,
            last_verification_result=VerificationResult(
                candidate_id="cand-mruby",
                location=candidate,
                status="need_more_context",
                confidence=0.6,
                explanation="Joern dataflow overlays unavailable; partial trace only.",
            ),
        )
    }
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="fix mruby crash",
        intent=TaskIntent(vulnerability_family="native_cve"),
        metadata={
            "index_status": IndexStatus(
                exists=True,
                metadata={
                    "joern_dataflow_ok": False,
                    "joern_structural_ok": True,
                    "joern_load_mode": "structural_only",
                    "joern_error": "joern default overlays failed during CPG creation",
                },
            ),
            "backend_degradations": [
                {
                    "backend": "joern",
                    "operation": "dataflow_slice",
                    "status": "degraded",
                    "error_kind": "overlay_failure",
                    "error": "joern default overlays failed",
                }
            ],
        },
    )

    report = orchestrator._build_final_report(request, candidate_states)
    fixer_context = report.to_prompt_context(for_fixer=True)

    assert report.analysis_degraded is True
    assert "ANALYSIS DEGRADED" in fixer_context
    # Concrete prescriptive guidance must be present.
    assert "silent crash-site guard" in fixer_context
    assert "post-repro" in fixer_context
    # Healthy reports should not include this warning.
    healthy_request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        metadata={"index_status": IndexStatus(exists=True, metadata={"joern_dataflow_ok": True})},
    )
    healthy_report = orchestrator._build_final_report(healthy_request, candidate_states)
    assert healthy_report.analysis_degraded is False
    assert "ANALYSIS DEGRADED" not in healthy_report.to_prompt_context(for_fixer=True)


def test_final_report_tightens_actionable_lines_from_trace_anchor(tmp_path):
    """A chunk-wide confirmed candidate should be narrowed to the precise sink line.

    Regression for the ``njs.cve-2022-32414`` failure where the verification
    layer correctly confirmed ``src/njs_async.c`` but reported
    ``line_start=1, line_end=151`` (a whole-file slice).  The fixer prompt
    then defaulted to the ASAN top-of-stack file because it had no precise
    pointer for the actionable file.  ``_tighten_candidate_from_trace``
    should pick the sink trace node at line 96 and update the candidate.
    """
    orchestrator = SecurityOrchestrator()
    chunk_candidate = CandidateLocation(
        file_path="src/njs_async.c",
        symbol="",
        line_start=1,
        line_end=151,
        confidence=0.9,
    )
    sink = TraceNode(
        node_id="crash_anchor:src/njs_async.c:96",
        kind="sink",
        file_path="src/njs_async.c",
        symbol="njs_await_fulfilled",
        line_start=96,
        line_end=96,
    )
    distractor = TraceNode(
        node_id="other:src/njs_vmcode.c:802",
        kind="sink",
        file_path="src/njs_vmcode.c",
        symbol="njs_vmcode_interpreter",
        line_start=802,
        line_end=802,
    )
    state = CandidateState(
        candidate=chunk_candidate,
        status="confirmed",
        current_confidence=0.9,
        trace_result=TraceResult(
            candidate_id="cand-1",
            trace_status="complete",
            trace_chain=[sink, distractor],
        ),
        last_verification_result=VerificationResult(
            candidate_id="cand-1",
            location=chunk_candidate,
            status="confirmed",
            confidence=0.9,
        ),
    )
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        metadata={"index_status": IndexStatus(exists=True)},
    )

    report = orchestrator._build_final_report(request, {"cand-1": state})

    assert len(report.actionable_locations) == 1
    actionable = report.actionable_locations[0]
    assert actionable.file_path == "src/njs_async.c"
    assert actionable.line_start == 96
    assert actionable.line_end == 96
    assert actionable.symbol == "njs_await_fulfilled"


def test_final_report_does_not_widen_already_precise_candidate(tmp_path):
    """A candidate that already has a tight line window should be left alone."""
    orchestrator = SecurityOrchestrator()
    precise_candidate = CandidateLocation(
        file_path="src/foo.c",
        symbol="bar",
        line_start=42,
        line_end=44,
        confidence=0.85,
    )
    coarse_node = TraceNode(
        node_id="rag_chunk:src/foo.c:1",
        kind="boundary",
        file_path="src/foo.c",
        symbol="bar",
        line_start=1,
        line_end=200,
    )
    state = CandidateState(
        candidate=precise_candidate,
        status="confirmed",
        current_confidence=0.85,
        trace_result=TraceResult(
            candidate_id="cand-1",
            trace_status="complete",
            trace_chain=[coarse_node],
        ),
        last_verification_result=VerificationResult(
            candidate_id="cand-1",
            location=precise_candidate,
            status="confirmed",
            confidence=0.85,
        ),
    )
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        metadata={"index_status": IndexStatus(exists=True)},
    )

    report = orchestrator._build_final_report(request, {"cand-1": state})

    actionable = report.actionable_locations[0]
    assert actionable.line_start == 42
    assert actionable.line_end == 44


def test_final_report_tightening_requires_symbol_match_when_candidate_has_symbol(tmp_path):
    """Cross-symbol crash anchors in the same file must NOT tighten a candidate.

    Regression for the ``njs.cve-2022-32414`` post-mortem on run
    20260505_143408.  The confirmed candidate's symbol was
    ``njs_function_native_call`` but the trace_chain contained sink
    nodes for three different functions in the same file — including
    ``njs_function_call2`` at line 600 (the lowest line, the previous
    tie-breaker winner).  Without symbol gating the tightener pulled the
    candidate to ``:600`` instead of ``:739``, mis-pointing the fixer
    prompt at a different function.
    """
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(
        file_path="src/njs_function.c",
        symbol="njs_function_native_call",
        line_start=600,
        line_end=777,
        confidence=0.85,
    )
    other_symbol_low_line = TraceNode(
        node_id="cand:crash_anchor:src/njs_function.c:600:sink",
        kind="sink",
        file_path="src/njs_function.c",
        symbol="njs_function_call2",
        line_start=600,
        line_end=600,
    )
    matching_symbol_higher_line = TraceNode(
        node_id="cand:crash_anchor:src/njs_function.c:739:sink",
        kind="sink",
        file_path="src/njs_function.c",
        symbol="njs_function_native_call",
        line_start=739,
        line_end=739,
    )
    yet_another_symbol = TraceNode(
        node_id="cand:crash_anchor:src/njs_function.c:777:sink",
        kind="sink",
        file_path="src/njs_function.c",
        symbol="njs_function_frame_invoke",
        line_start=777,
        line_end=777,
    )
    state = CandidateState(
        candidate=candidate,
        status="confirmed",
        current_confidence=0.86,
        trace_result=TraceResult(
            candidate_id="cand-1",
            trace_status="partial",
            trace_chain=[other_symbol_low_line, matching_symbol_higher_line, yet_another_symbol],
        ),
        last_verification_result=VerificationResult(
            candidate_id="cand-1",
            location=candidate,
            status="confirmed",
            confidence=0.86,
        ),
    )
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        metadata={"index_status": IndexStatus(exists=True)},
    )

    report = orchestrator._build_final_report(request, {"cand-1": state})
    actionable = report.actionable_locations[0]
    assert actionable.line_start == 739
    assert actionable.line_end == 739
    assert actionable.symbol == "njs_function_native_call"


def test_normalize_symbol_strips_scope_and_lowercases():
    norm = SecurityOrchestrator._normalize_symbol
    assert norm("Foo::bar") == "bar"
    assert norm("ns::Foo::bar(int, char *)") == "bar"
    assert norm("module.func") == "func"
    assert norm("PLAIN") == "plain"
    assert norm("") == ""
    assert norm(None) == ""


def test_final_report_ignores_trace_nodes_for_other_files(tmp_path):
    """A trace anchor in a different file must not overwrite candidate lines.

    Distinguishes legitimate per-file tightening from cross-file
    contamination, which would otherwise pull the crash-site coordinates
    onto the root-cause candidate and reproduce the original bug in
    reverse.
    """
    orchestrator = SecurityOrchestrator()
    candidate = CandidateLocation(
        file_path="src/njs_async.c",
        symbol="",
        line_start=1,
        line_end=151,
        confidence=0.9,
    )
    other_file_sink = TraceNode(
        node_id="crash_anchor:src/njs_vmcode.c:802",
        kind="sink",
        file_path="src/njs_vmcode.c",
        symbol="njs_vmcode_interpreter",
        line_start=802,
        line_end=802,
    )
    state = CandidateState(
        candidate=candidate,
        status="confirmed",
        current_confidence=0.9,
        trace_result=TraceResult(
            candidate_id="cand-1",
            trace_status="complete",
            trace_chain=[other_file_sink],
        ),
        last_verification_result=VerificationResult(
            candidate_id="cand-1",
            location=candidate,
            status="confirmed",
            confidence=0.9,
        ),
    )
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="t",
        intent=TaskIntent(vulnerability_family="native_cve"),
        metadata={"index_status": IndexStatus(exists=True)},
    )

    report = orchestrator._build_final_report(request, {"cand-1": state})

    actionable = report.actionable_locations[0]
    assert actionable.file_path == "src/njs_async.c"
    assert actionable.line_start == 1
    assert actionable.line_end == 151


def test_orchestrator_clamps_llm_loop_max_steps(tmp_path):
    orchestrator = SecurityOrchestrator(model_name="fake-model")
    request = RunRequest(
        run_mode="fresh_scan",
        project_root=str(tmp_path),
        task="find bug",
        intent=TaskIntent(vulnerability_family="generic_security", max_iterations=20),
        max_iterations=20,
        metadata={"index_status": IndexStatus(exists=True, updated=True, indexed_files=1)},
    )

    with patch(
        "minisweagent.security.orchestrator.run_agent_loop",
        AsyncMock(return_value={"stop_reason": "done"}),
    ) as run_loop:
        asyncio.run(orchestrator.run(request))

    assert run_loop.await_args.kwargs["max_steps"] == 24
