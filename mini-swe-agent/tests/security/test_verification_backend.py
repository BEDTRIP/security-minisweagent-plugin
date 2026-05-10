from minisweagent.security.backends.verification_backend import VerificationPolicyHints
from minisweagent.security.models import CandidateLocation, SecurityEvidence, TaskIntent, TraceNode, TraceResult


def test_native_cve_policy_matches_sanitizer_evidence():
    hints = VerificationPolicyHints()
    intent = TaskIntent(vulnerability_family="native_cve")
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="broken",
        trace_nodes=[TraceNode(node_id="n1", summary="AddressSanitizer SEGV in parser state machine")],
    )
    rag_hits = [
        SecurityEvidence(
            source="report",
            kind="chunk",
            summary="Stack trace points to src/parser.c:42 with null dereference",
            tags=["sanitizer"],
        )
    ]

    assert hints.matches_family(intent, trace, [], rag_hits)


def test_dependency_policy_does_not_match_native_crash_evidence():
    hints = VerificationPolicyHints()
    intent = TaskIntent(vulnerability_family="dependency_cve")
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="broken",
        trace_nodes=[TraceNode(node_id="n1", summary="AddressSanitizer SEGV in parser state machine")],
    )
    rag_hits = [
        SecurityEvidence(
            source="report",
            kind="chunk",
            summary="Stack trace points to src/parser.c:42 with null dereference",
            tags=["sanitizer"],
        )
    ]

    assert not hints.matches_family(intent, trace, [], rag_hits)


def test_native_cve_crash_text_confirms_without_source_to_sink_trace():
    hints = VerificationPolicyHints()
    intent = TaskIntent(vulnerability_family="native_cve")
    candidate = CandidateLocation(file_path="src/vmcode.c", symbol="vm_step", line_start=802, line_end=802)
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="partial",
        trace_nodes=[
            TraceNode(node_id="n1", file_path="src/other.c", line_start=12, summary="async state"),
        ],
        source_nodes=[],
        sink_nodes=[],
        trace_edges=[],
    )
    rag_hits = [
        SecurityEvidence(
            source="report",
            kind="chunk",
            summary="AddressSanitizer SEGV in src/vmcode.c:802 due to null dereference",
            tags=["sanitizer"],
        )
    ]

    requirements = hints.confirmation_requirements(candidate, intent, trace, [], rag_hits)

    assert hints.matches_family(intent, trace, [], rag_hits)
    assert requirements["confirmable"] is True
    assert "Missing trace edge or path signal." not in requirements["missing_requirements"]
    assert requirements["has_crash_alignment"] is True


def test_native_cve_still_requires_candidate_locality():
    hints = VerificationPolicyHints()
    intent = TaskIntent(vulnerability_family="native_cve")
    candidate = CandidateLocation(file_path="src/vmcode.c", symbol="vm_step", line_start=802, line_end=802)
    trace = TraceResult(
        candidate_id="cand-1",
        trace_status="partial",
        trace_nodes=[
            TraceNode(node_id="n1", file_path="src/other.c", line_start=12, summary="AddressSanitizer SEGV"),
        ],
    )
    rag_hits = [
        SecurityEvidence(
            source="report",
            kind="chunk",
            summary="AddressSanitizer SEGV in src/other.c:42 due to null dereference",
            tags=["sanitizer"],
        )
    ]

    requirements = hints.confirmation_requirements(candidate, intent, trace, [], rag_hits)

    assert requirements["confirmable"] is False
    assert "Crash evidence is not tied to the candidate location." in requirements["missing_requirements"]


def test_native_cve_locality_accepts_file_plus_symbol_without_line_in_text():
    """File + symbol both present is locality enough.

    Sanitizer dumps frequently elide the source line (``SUMMARY: ASAN ...
    file.c in fn`` or release-stripped ASAN frames).  When the candidate
    has a concrete ``line_start``, the legacy locality matcher demanded
    that the same line literal show up within ~80 chars of the file path
    in evidence text.  That demand was the dominant cause of
    ``need_more_context`` verdicts in the eval run — the file and symbol
    matched but the line was not in the dump, so the gate stalled.
    """
    hints = VerificationPolicyHints()
    candidate = CandidateLocation(
        file_path="src/parser.c",
        symbol="parse_value",
        line_start=42,
        line_end=42,
    )
    evidence_text = (
        "AddressSanitizer: heap-buffer-overflow\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow src/parser.c in parse_value"
    )

    assert hints._text_matches_candidate_location(candidate, evidence_text)


def test_locality_still_rejects_when_only_file_matches():
    """Without a matching symbol or matching line the gate must still
    refuse to award locality.  A bare file mention is not enough — that
    would mark every candidate inside a touched file as locally relevant
    and defeat the purpose of the gate.
    """
    hints = VerificationPolicyHints()
    candidate = CandidateLocation(
        file_path="src/parser.c",
        symbol="parse_value",
        line_start=42,
        line_end=42,
    )
    # File matches but neither the symbol nor any nearby line literal does.
    evidence_text = "Stack trace mentions src/parser.c (no symbols, line 9000)."

    assert hints._text_matches_candidate_location(candidate, evidence_text) is False
