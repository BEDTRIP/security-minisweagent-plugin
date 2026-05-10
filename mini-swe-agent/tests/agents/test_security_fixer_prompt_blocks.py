"""Tests for the fixer-prompt helper blocks introduced in the
``njs.cve-2022-32414`` post-mortem (canvas-secb-20260505).

Covers:

* ``_build_primary_target_block`` — surfaces the top actionable candidate
  at the very top of the fixer prompt and warns the LLM when the ASAN
  top-of-stack lives in a different file than the verified root cause.
* ``_build_proactive_uaf_warning_block`` — injects the use-after-free
  guidance into the *first* fixer prompt (instead of waiting for a
  failed repair attempt) when family is ``native_cve`` and either the
  root-cause / crash-site files differ or the verification recommends
  lifetime-style remediations.
"""

from __future__ import annotations

from minisweagent.agents.security import SecurityAgent
from minisweagent.security.models import (
    CandidateLocation,
    FinalSecurityReport,
    IndexStatus,
    TaskIntent,
    VerificationResult,
)


def _agent() -> SecurityAgent:
    """Build a bare ``SecurityAgent`` instance bypassing ``__init__``.

    The blocks under test are pure functions of ``FinalSecurityReport``
    and don't touch any agent-instance state, so we only need ``self``
    to be a ``SecurityAgent`` (for class-level constants like
    ``_LIFETIME_PATTERN_KEYWORDS`` and ``_UAF_GUIDANCE_BODY``).
    """
    return SecurityAgent.__new__(SecurityAgent)


def _report(
    *,
    family: str = "native_cve",
    actionable: list[CandidateLocation] | None = None,
    crash_sites: list[dict] | None = None,
    remediation_summary: list[str] | None = None,
    verification_results: list[VerificationResult] | None = None,
) -> FinalSecurityReport:
    return FinalSecurityReport(
        task="Investigate CVE",
        intent=TaskIntent(
            vulnerability_family=family,
            metadata={"crash_sites": crash_sites or []},
        ),
        index_status=IndexStatus(exists=True, indexed_files=1),
        actionable_locations=actionable or [],
        suspicious_locations=actionable or [],
        verification_results=verification_results or [],
        remediation_summary=remediation_summary or [],
    )


def test_primary_target_block_empty_when_no_actionable_candidate():
    agent = _agent()
    report = _report(actionable=[])
    assert agent._build_primary_target_block(report) == ""
    assert agent._build_primary_target_block(None) == ""


def test_primary_target_block_renders_top_candidate_with_line_range():
    agent = _agent()
    primary = CandidateLocation(
        file_path="src/njs_async.c",
        symbol="njs_await_fulfilled",
        line_start=96,
        line_end=96,
        confidence=0.93,
        source_signals=["trace_sink_confirmed", "verification_confirmed"],
    )
    block = agent._build_primary_target_block(_report(actionable=[primary]))

    assert block.startswith("PRIMARY ROOT-CAUSE LOCATION (verified — patch this first):\n")
    assert "src/njs_async.c::njs_await_fulfilled:96" in block
    assert "confidence=0.93" in block
    assert block.endswith("\n\n")


def test_primary_target_block_warns_when_crash_site_differs_from_root_cause():
    agent = _agent()
    primary = CandidateLocation(
        file_path="src/njs_async.c",
        symbol="njs_await_fulfilled",
        line_start=96,
        confidence=0.93,
    )
    crash_sites = [
        {
            "file_path": "src/njs_vmcode.c",
            "line": 802,
            "symbol": "njs_vmcode_interpreter",
        }
    ]
    block = agent._build_primary_target_block(
        _report(actionable=[primary], crash_sites=crash_sites)
    )

    assert "src/njs_vmcode.c:802 in njs_vmcode_interpreter" in block
    assert "crash *site*" in block
    assert "Open the primary target file FIRST" in block


def test_primary_target_block_no_warning_when_files_match():
    agent = _agent()
    primary = CandidateLocation(
        file_path="src/foo.c",
        symbol="bar",
        line_start=10,
        confidence=0.7,
    )
    crash_sites = [{"file_path": "src/foo.c", "line": 12, "symbol": "bar"}]
    block = agent._build_primary_target_block(
        _report(actionable=[primary], crash_sites=crash_sites)
    )
    assert "crash *site*" not in block
    assert "src/foo.c::bar:10" in block


def test_proactive_uaf_warning_skipped_when_family_not_native_cve():
    agent = _agent()
    primary = CandidateLocation(file_path="a.py", line_start=1, confidence=0.9)
    crash_sites = [{"file_path": "b.py", "line": 1}]
    report = _report(
        family="generic_security",
        actionable=[primary],
        crash_sites=crash_sites,
    )
    assert agent._build_proactive_uaf_warning_block(report) == ""


def test_proactive_uaf_warning_fires_on_split_files():
    """Files differ between root cause and ASAN crash site -> proactive warning."""
    agent = _agent()
    primary = CandidateLocation(
        file_path="src/njs_async.c",
        symbol="njs_await_fulfilled",
        line_start=96,
        confidence=0.93,
    )
    crash_sites = [
        {
            "file_path": "src/njs_vmcode.c",
            "line": 802,
            "symbol": "njs_vmcode_interpreter",
        }
    ]
    block = agent._build_proactive_uaf_warning_block(
        _report(actionable=[primary], crash_sites=crash_sites)
    )

    assert block != ""
    assert "PROACTIVE WARNING" in block
    assert "USE-AFTER-FREE" in block
    assert "src/njs_async.c" in block
    assert "src/njs_vmcode.c" in block
    assert "STOP adding guards at the dereference" in block
    assert block.endswith("\n\n")


def test_proactive_uaf_warning_fires_on_lifetime_keyword_in_recommendations():
    """Even with no ASAN split, lifetime/async wording in the verification
    output should pre-arm the fixer with the UAF guidance."""
    agent = _agent()
    primary = CandidateLocation(
        file_path="src/foo.c",
        symbol="frob",
        line_start=42,
        confidence=0.8,
    )
    crash_sites = [{"file_path": "src/foo.c", "line": 42, "symbol": "frob"}]
    verification = VerificationResult(
        candidate_id="c1",
        location=primary,
        status="confirmed",
        confidence=0.8,
        recommended_fix_patterns=[
            "Invalidate dangling pointer at free time across the async boundary."
        ],
    )
    report = _report(
        actionable=[primary],
        crash_sites=crash_sites,
        verification_results=[verification],
    )

    block = agent._build_proactive_uaf_warning_block(report)
    assert "PROACTIVE WARNING" in block
    assert "lifetime / async ownership" in block
    assert "STOP adding guards at the dereference" in block


def test_proactive_uaf_warning_silent_when_no_signal():
    agent = _agent()
    primary = CandidateLocation(file_path="src/foo.c", line_start=10, confidence=0.7)
    crash_sites = [{"file_path": "src/foo.c", "line": 10}]
    report = _report(
        actionable=[primary],
        crash_sites=crash_sites,
        remediation_summary=["Validate input length"],
    )
    assert agent._build_proactive_uaf_warning_block(report) == ""


def test_proactive_uaf_warning_handles_missing_crash_site():
    agent = _agent()
    primary = CandidateLocation(file_path="src/foo.c", line_start=10, confidence=0.7)
    verification = VerificationResult(
        candidate_id="c1",
        location=primary,
        status="confirmed",
        confidence=0.7,
        recommended_fix_patterns=["Use-after-free in callback chain"],
    )
    report = _report(
        actionable=[primary],
        crash_sites=[],
        verification_results=[verification],
    )
    block = agent._build_proactive_uaf_warning_block(report)
    assert "PROACTIVE WARNING" in block
    assert "lifetime / async ownership" in block


def test_first_crash_site_returns_first_dict_with_file_path():
    agent = _agent()
    crash_sites = [
        {"file_path": "", "line": 1},
        {"file_path": "src/a.c", "line": 5},
        {"file_path": "src/b.c", "line": 7},
    ]
    report = _report(crash_sites=crash_sites)
    assert agent._first_crash_site(report) == crash_sites[1]


def test_first_crash_site_returns_none_when_metadata_empty():
    agent = _agent()
    report = _report(crash_sites=[])
    assert agent._first_crash_site(report) is None
    assert agent._first_crash_site(None) is None
