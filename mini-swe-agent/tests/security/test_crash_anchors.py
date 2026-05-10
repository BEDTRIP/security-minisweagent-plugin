"""Tests for sanitizer crash-anchor extraction (B6) and retrieval injection."""

from __future__ import annotations

import asyncio
from pathlib import Path

from minisweagent.agents.security import _extract_crash_anchors
from minisweagent.security.backends.retrieval_backend import RetrievalBackend
from minisweagent.security.models import (
    CandidateLocation,
    CrashAnchor,
    RetrievalResult,
    TaskIntent,
)
from minisweagent.security.retrieval import (
    RetrievalSubagent,
    _build_retrieval_message,
    _candidates_from_anchors,
)

_ASAN_DUMP = """
=================================================================
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000d0 at pc 0x55... bp 0x7fff... sp 0x7fff...
READ of size 4 at 0x6020000000d0 thread T0
    #0 0x55... in njs_string_match /workspace/src/njs_string.c:1234:5
    #1 0x55... in njs_invoke /workspace/src/njs_vm.c:42:7
    #2 0x55... in main /workspace/main.c:10:3
0x6020000000d0 is located 0 bytes after 16-byte region
SUMMARY: AddressSanitizer: heap-buffer-overflow /workspace/src/njs_string.c:1234:5 in njs_string_match
==1234==ABORTING
"""


def test_extract_crash_anchors_parses_asan_frames(tmp_path):
    project_root = tmp_path / "workspace"
    project_root.mkdir()
    text = _ASAN_DUMP.replace("/workspace/", str(project_root) + "/")

    anchors = _extract_crash_anchors(text, project_root=project_root)

    assert anchors, "Expected at least one crash anchor from a clean ASAN dump"
    top = anchors[0]
    # SUMMARY appears before the frames in the dump, so it gets registered
    # first and ends up as the canonical top anchor (frame 0 frame is the
    # same source location and gets deduplicated).
    assert top.file_path == "src/njs_string.c"
    assert top.line == 1234
    assert top.column == 5
    assert top.symbol == "njs_string_match"
    assert top.severity in {"heap-buffer-overflow", "AddressSanitizer", "heap-buffer-overflow"}
    files = {a.file_path for a in anchors}
    assert files >= {"src/njs_string.c", "src/njs_vm.c", "main.c"}


def test_extract_crash_anchors_handles_text_without_sanitizer():
    assert _extract_crash_anchors("nothing to see here", project_root=Path(".")) == []


def test_extract_crash_anchors_dedups_same_file_line(tmp_path):
    """A SUMMARY line and a frame pointing to the same site collapse to one anchor."""
    project_root = tmp_path
    text = (
        "==42==ERROR: AddressSanitizer: heap-use-after-free\n"
        "    #0 0x... in foo /workspace/src/a.c:10:3\n"
        "SUMMARY: AddressSanitizer: heap-use-after-free /workspace/src/a.c:10:3 in foo\n"
        "==42==ABORTING\n"
    )
    anchors = _extract_crash_anchors(text, project_root=project_root)
    keys = {(a.file_path, a.line) for a in anchors}
    assert ("src/a.c", 10) in keys
    assert len(anchors) == len(keys), "duplicates were not collapsed"


def test_extract_crash_anchors_preserves_src_prefix_for_foreign_absolute_paths(tmp_path):
    project_root = tmp_path / "njs"
    project_root.mkdir()
    text = (
        "==42==ERROR: AddressSanitizer: SEGV\n"
        "SUMMARY: AddressSanitizer: SEGV "
        "/home/q1iq/Documents/origin/njs_f65981b/src/njs_vmcode.c:802:27 "
        "in njs_vmcode_interpreter\n"
        "    #0 0x... in njs_vmcode_interpreter "
        "/src/njs/src/njs_vmcode.c:802:27\n"
    )

    anchors = _extract_crash_anchors(text, project_root=project_root)

    assert anchors
    assert {anchor.file_path for anchor in anchors} == {"src/njs_vmcode.c"}


def test_extract_crash_anchors_caps_to_max(tmp_path):
    frames = "\n".join(
        f"    #{i} 0x{i:08x} in fn{i} /workspace/src/file{i}.c:{100 + i}:1"
        for i in range(20)
    )
    text = (
        "==42==ERROR: AddressSanitizer: signed-integer-overflow\n"
        f"{frames}\n"
        "==42==ABORTING\n"
    )
    anchors = _extract_crash_anchors(text, project_root=tmp_path, max_anchors=5)
    assert len(anchors) <= 5


def test_candidates_from_anchors_builds_narrow_window():
    anchors = [
        CrashAnchor(file_path="src/a.c", line=200, symbol="foo", frame=0, severity="heap-buffer-overflow"),
        CrashAnchor(file_path="src/a.c", line=400, symbol="bar", frame=1),
    ]
    candidates = _candidates_from_anchors(anchors)
    assert len(candidates) == 2

    primary = candidates[0]
    assert primary.file_path == "src/a.c"
    assert primary.line_start == 180
    assert primary.line_end == 220
    assert primary.confidence >= 0.9
    assert primary.metadata["crash_anchor"] is True
    assert primary.metadata["anchor_line"] == 200
    assert primary.source_signals[0] == "sanitizer:asan"


def test_inject_anchor_candidates_pins_top_location(tmp_path):
    sub = RetrievalSubagent(
        retrieval_limit=4,
        backend=RetrievalBackend(),
    )
    base = RetrievalResult(
        alerts=[],
        rag_hits=[],
        correlated_candidates=[
            CandidateLocation(file_path="src/other.c", symbol="other", line_start=10, line_end=20, confidence=0.4)
        ],
        top_locations=[
            CandidateLocation(file_path="src/other.c", symbol="other", line_start=10, line_end=20, confidence=0.4)
        ],
        coverage_gaps=[],
        new_candidates=[
            CandidateLocation(file_path="src/other.c", symbol="other", line_start=10, line_end=20, confidence=0.4)
        ],
    )
    anchor = CrashAnchor(file_path="src/a.c", line=200, symbol="foo")

    refined = sub._inject_anchor_candidates(base, [anchor])

    assert refined.top_locations
    top = refined.top_locations[0]
    assert top.file_path == "src/a.c"
    assert top.metadata.get("crash_anchor") is True
    assert "Pinned crash-site anchors as primary candidates." in refined.coverage_gaps


def test_inject_anchor_candidates_skips_when_already_covered():
    sub = RetrievalSubagent(retrieval_limit=4, backend=RetrievalBackend())
    existing = CandidateLocation(
        file_path="src/a.c", symbol="foo", line_start=190, line_end=210, confidence=0.5
    )
    base = RetrievalResult(
        alerts=[],
        rag_hits=[],
        correlated_candidates=[existing],
        top_locations=[existing],
        coverage_gaps=[],
        new_candidates=[existing],
    )
    anchor = CrashAnchor(file_path="src/a.c", line=200, symbol="foo")

    refined = sub._inject_anchor_candidates(base, [anchor])

    # The existing candidate already brackets the anchor line, so we must not
    # append an extra anchor candidate.
    assert len(refined.correlated_candidates) == 1
    assert refined.correlated_candidates[0].file_path == "src/a.c"


def test_build_retrieval_message_lists_crash_anchors():
    intent = TaskIntent(vulnerability_family="native_cve")
    msg = _build_retrieval_message(
        task="trace it",
        intent=intent,
        candidate_summary={},
        followup_constraints=[],
        crash_anchors=[
            CrashAnchor(file_path="src/a.c", line=200, symbol="foo", frame=0, severity="heap-buffer-overflow"),
        ],
    )
    assert "Sanitizer crash-site anchors" in msg
    assert "file=src/a.c" in msg
    assert "symbol=foo" in msg


def test_retrieval_run_does_not_explode_when_no_anchors(tmp_path):
    """Sanity: passing an empty list of anchors leaves results untouched."""

    sub = RetrievalSubagent(retrieval_limit=4, backend=RetrievalBackend())

    async def fake_fallback(**kwargs):
        return RetrievalResult(
            alerts=[],
            rag_hits=[],
            correlated_candidates=[],
            top_locations=[],
            coverage_gaps=[],
            new_candidates=[],
        )

    sub._fallback_run = fake_fallback  # type: ignore[assignment]

    async def fake_llm_run(**kwargs):
        return None

    sub._llm_run = fake_llm_run  # type: ignore[assignment]

    result = asyncio.run(
        sub.run(
            task="t",
            intent=TaskIntent(vulnerability_family="native_cve"),
            project_root=tmp_path,
            crash_anchors=[],
        )
    )
    assert result.correlated_candidates == []
    assert result.top_locations == []
