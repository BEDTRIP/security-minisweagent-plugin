from minisweagent.security.intent import TaskIntentResolver, merge_anchor_crash_sites
from minisweagent.security.models import CrashAnchor, TaskIntent


def test_resolver_builds_xss_profile():
    intent = TaskIntentResolver().resolve("Найди и исправь XSS в шаблонах")

    assert intent.vulnerability_family == "xss"
    assert "CWE-79" in intent.cwe_ids
    assert "semgrep" in intent.enabled_sast_tools
    assert "input_boundary" in intent.preferred_tags
    assert "template render user input" in intent.query_expansions


def test_resolver_builds_dependency_profile_from_cve():
    intent = TaskIntentResolver().resolve("Проверь dependency CVE-2024-12345")

    assert intent.vulnerability_family == "dependency_cve"
    assert intent.cve_ids == ["CVE-2024-12345"]
    assert intent.enabled_sast_tools == ["pip-audit", "safety"]


def test_resolver_builds_native_cve_profile_from_sanitizer_report():
    intent = TaskIntentResolver().resolve(
        "Investigate CVE-2024-9999: AddressSanitizer SEGV in function parse_value at src/parser.c:42"
    )

    assert intent.vulnerability_family == "native_cve"
    assert intent.cve_ids == ["CVE-2024-9999"]
    assert intent.enabled_sast_tools == []
    assert "sanitizer" in intent.preferred_tags
    assert intent.metadata["crash_sites"] == [
        {"file_path": "src/parser.c", "line": 42, "symbol": ""}
    ]


def test_resolver_extracts_native_cve_asan_stack_frame_symbol():
    intent = TaskIntentResolver().resolve(
        "AddressSanitizer: SEGV\n"
        "#0 0x55d073d199be in njs_vmcode_interpreter /src/njs/src/njs_vmcode.c:802:21"
    )

    assert intent.vulnerability_family == "native_cve"
    assert intent.metadata["crash_sites"] == [
        {"file_path": "/src/njs/src/njs_vmcode.c", "line": 802, "symbol": "njs_vmcode_interpreter"}
    ]


def test_resolver_extracts_lineless_summary_crash_site():
    """Sanitizer ``SUMMARY`` lines often elide the source line.

    The strict ``file:line`` regex misses these, leaving ``crash_sites``
    empty and making ``has_metadata_crash_site`` always False for native
    CVEs.  The lineless fallback should still produce a (file, symbol)
    record so the verification gate can match candidates by locality.
    """
    intent = TaskIntentResolver().resolve(
        "AddressSanitizer: heap-buffer-overflow\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow archive_read_support_format_lha.c in lha_crc16"
    )

    assert intent.vulnerability_family == "native_cve"
    crash_sites = intent.metadata["crash_sites"]
    assert {"file_path": "archive_read_support_format_lha.c", "line": None, "symbol": "lha_crc16"} in crash_sites


def test_resolver_extracts_symbol_first_lineless_stack_frame():
    """ASAN frames printed as ``in <symbol> <file>`` (no ``:line``).

    Common when the binary is symbolised but DWARF locations are missing,
    e.g. release builds.  Without the symbol-first fallback these frames
    contribute zero crash-site evidence and the gate stalls on
    ``need_more_context``.
    """
    intent = TaskIntentResolver().resolve(
        "Crash: native CVE\n"
        "#3 0xdead in flush_ref_samples libaaccoder.c"
    )

    assert intent.vulnerability_family == "native_cve"
    assert {"file_path": "libaaccoder.c", "line": None, "symbol": "flush_ref_samples"} in intent.metadata["crash_sites"]


def test_strict_file_line_match_takes_precedence_over_lineless():
    """When the same (file, symbol) appears with and without a line, the
    strict ``file:line`` entry wins and the lineless fallback is skipped
    so we don't fragment the crash_sites list with duplicates.
    """
    intent = TaskIntentResolver().resolve(
        "AddressSanitizer: heap overflow\n"
        "#0 in parse_value src/parser.c:42\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow src/parser.c in parse_value"
    )

    crash_sites = intent.metadata["crash_sites"]
    assert {"file_path": "src/parser.c", "line": 42, "symbol": "parse_value"} in crash_sites
    assert all(
        site != {"file_path": "src/parser.c", "line": None, "symbol": "parse_value"} for site in crash_sites
    )


def test_merge_anchor_crash_sites_appends_only_new_anchors():
    """``merge_anchor_crash_sites`` must preserve regex-derived sites and
    add structured anchors that are not already represented.  Native-CVE
    confirmation depends on this — without the merge the verification
    gate sees only what the regex caught and misses anchors extracted
    from the sanitizer dump's structured fields.
    """
    intent = TaskIntent(
        vulnerability_family="native_cve",
        metadata={"crash_sites": [{"file_path": "src/parser.c", "line": 42, "symbol": "parse_value"}]},
    )
    anchors = [
        # Already represented (same file/line/symbol) -> not duplicated.
        CrashAnchor(file_path="src/parser.c", line=42, symbol="parse_value", frame_index=0),
        # New (different line) -> appended.
        CrashAnchor(file_path="src/parser.c", line=99, symbol="caller_fn", frame_index=1),
        # Empty file path -> dropped.
        CrashAnchor(file_path="", line=10, symbol="ignored", frame_index=2),
        # Lineless anchor (line=0) -> stored with line=None.
        CrashAnchor(file_path="src/other.c", line=0, symbol="other_fn", frame_index=3),
    ]

    merged = merge_anchor_crash_sites(intent, anchors)

    assert merged is intent
    sites = merged.metadata["crash_sites"]
    assert len(sites) == 3
    assert {"file_path": "src/parser.c", "line": 42, "symbol": "parse_value"} in sites
    assert {"file_path": "src/parser.c", "line": 99, "symbol": "caller_fn"} in sites
    assert {"file_path": "src/other.c", "line": None, "symbol": "other_fn"} in sites


def test_merge_anchor_crash_sites_skips_non_native_intents():
    """Only native CVEs use ``crash_sites`` for confirmation; other
    families must not receive merged anchors (they would just be noise).
    """
    intent = TaskIntent(vulnerability_family="xss", metadata={})
    merge_anchor_crash_sites(intent, [CrashAnchor(file_path="x.c", line=1, symbol="y", frame_index=0)])

    assert intent.metadata == {}
