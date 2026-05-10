"""Focused tests for ``FinalSecurityReport.to_prompt_context(for_fixer=True)``.

These cover the fixer-prompt guidance emitted when no candidate was
confirmed by the verification gate — historically the dominant outcome
on the SEC-bench eval split, where the fixer received an empty context
and silently bolted on crash-site guards that converted ASAN crashes
into NameErrors / TypeErrors and lost ``post_repro``.
"""

from __future__ import annotations

from minisweagent.security.models import (
    CandidateLocation,
    FinalSecurityReport,
    IndexStatus,
    TaskIntent,
    VerificationResult,
)


def _build_report(
    *,
    actionable: list[CandidateLocation] | None = None,
    suspicious: list[CandidateLocation] | None = None,
    crash_sites: list[dict[str, object]] | None = None,
    verification_results: list[VerificationResult] | None = None,
) -> FinalSecurityReport:
    intent_metadata: dict[str, object] = {}
    if crash_sites is not None:
        intent_metadata["crash_sites"] = crash_sites
    return FinalSecurityReport(
        task="Investigate CVE-2024-9999 (focused test fixture)",
        intent=TaskIntent(vulnerability_family="native_cve", metadata=intent_metadata),
        index_status=IndexStatus(exists=True, updated=True, indexed_files=42, metadata={}),
        actionable_locations=actionable or [],
        suspicious_locations=suspicious or [],
        verification_results=verification_results or [],
        run_id="run-test",
    )


def test_fixer_prompt_includes_no_confirmed_block_when_empty():
    """When the investigation produced zero candidates we still need
    actionable fixer guidance — previously this branch was silent and
    the fixer fell back to whatever was in the system prompt."""
    report = _build_report()

    rendered = report.to_prompt_context(for_fixer=True)

    assert "No confirmed actionable locations." in rendered
    assert "WORKFLOW WHEN NO CANDIDATE IS CONFIRMED:" in rendered
    assert "Reproduce the failure and patch the semantic root cause" in rendered
    assert "do not stop at a crash-site guard" in rendered.lower()


def test_fixer_prompt_includes_crash_sites_when_no_confirmed_candidates():
    """The intent layer collects sanitizer crash anchors via
    ``merge_anchor_crash_sites``; when the gate stalls those anchors are
    still the best concrete pointers we have for the fixer.  They must
    appear in the rendered prompt with file/line/symbol so the LLM
    doesn't have to re-parse the original ASAN dump.
    """
    report = _build_report(
        crash_sites=[
            {"file_path": "src/parser.c", "line": 42, "symbol": "parse_value"},
            {"file_path": "src/lha_archive.c", "line": None, "symbol": "lha_crc16"},
            {"file_path": "", "line": None, "symbol": "ignored_no_file"},
        ]
    )

    rendered = report.to_prompt_context(for_fixer=True)

    assert "Sanitizer-derived crash sites" in rendered
    assert "- src/parser.c:42 in parse_value" in rendered
    assert "- src/lha_archive.c in lha_crc16" in rendered
    # Empty-file entries are dropped to avoid producing bare bullets.
    assert "ignored_no_file" not in rendered


def test_fixer_prompt_skips_no_confirmed_block_when_actionable_present():
    """Sanity check: when there IS at least one actionable candidate the
    fixer should see "Confirmed actionable locations" and NOT the
    no-confirmed workflow block.  Mixing both blocks would contradict
    each other and confuse the LLM.
    """
    report = _build_report(
        actionable=[
            CandidateLocation(
                file_path="src/parser.c",
                symbol="parse_value",
                line_start=42,
                line_end=42,
                confidence=0.8,
                source_signals=["sanitizer_alignment"],
            )
        ],
        crash_sites=[{"file_path": "src/parser.c", "line": 42, "symbol": "parse_value"}],
    )

    rendered = report.to_prompt_context(for_fixer=True)

    assert "Confirmed actionable locations:" in rendered
    assert "WORKFLOW WHEN NO CANDIDATE IS CONFIRMED:" not in rendered
    assert "Sanitizer-derived crash sites" not in rendered


def test_non_fixer_prompt_does_not_emit_workflow_block():
    """Other consumers (e.g. the orchestrator's session prompt) should
    keep the older, terser no-confirmed message that tells the agent to
    stay in investigation mode.  The ``WORKFLOW`` block is fixer-only.
    """
    report = _build_report()

    rendered = report.to_prompt_context(for_fixer=False)

    assert "No confirmed actionable locations." in rendered
    assert "WORKFLOW WHEN NO CANDIDATE IS CONFIRMED:" not in rendered
    assert "Treat current candidates as investigative-only" in rendered
