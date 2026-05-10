"""Task intent resolution for the security orchestration stack."""

from __future__ import annotations

import re
from collections.abc import Iterable

from minisweagent.security.models import CrashAnchor, TaskIntent

# Pull native source-file extensions out of the regexes so the lineless
# patterns and the legacy ``file:line`` regex agree on what counts as a code
# file.  Header includes only the lower-cased base name; the regex flags add
# case-insensitivity.
_NATIVE_SOURCE_EXTENSIONS = ("c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx", "m", "mm")
_NATIVE_SOURCE_EXTENSION_RE = "(?:" + "|".join(_NATIVE_SOURCE_EXTENSIONS) + ")"

_PROFILE_DEFAULTS: dict[str, dict[str, object]] = {
    "xss": {
        "cwe_ids": ["CWE-79"],
        "search_focus": ["template_rendering", "unsafe_html_output", "input_to_output", "escaping"],
        "preferred_tags": ["input_boundary", "source", "sink", "cross_boundary"],
        "excluded_tags": ["sql_construction", "dependency"],
        "enabled_sast_tools": ["semgrep"],
        "query_expansions": [
            "unescaped html output",
            "template render user input",
            "dangerouslySetInnerHTML",
            "innerHTML",
            "jinja safe filter",
            "stored xss reflected xss",
        ],
    },
    "sqli": {
        "cwe_ids": ["CWE-89"],
        "search_focus": ["query_construction", "db_execution", "string_interpolation", "raw_queries"],
        "preferred_tags": ["sql_construction", "source", "sink", "input_boundary"],
        "excluded_tags": ["dependency", "network"],
        "enabled_sast_tools": ["semgrep", "bandit"],
        "query_expansions": [
            "raw sql query",
            "cursor execute user input",
            "string formatted query",
            "orm raw query",
            "unsafe database execution",
        ],
    },
    "command_injection": {
        "cwe_ids": ["CWE-78"],
        "search_focus": ["command_execution", "shell_wrappers", "process_arguments", "unsafe_subprocess"],
        "preferred_tags": ["command_execution", "source", "sink", "cross_boundary"],
        "excluded_tags": ["dependency"],
        "enabled_sast_tools": ["semgrep", "bandit"],
        "query_expansions": [
            "subprocess shell true",
            "os.system user input",
            "command execution input boundary",
            "unsafe popen",
            "command injection shell wrapper",
        ],
    },
    "dependency_cve": {
        "cwe_ids": [],
        "search_focus": ["manifest_versions", "advisories", "vulnerable_packages", "dependency_wrappers"],
        "preferred_tags": ["dependency"],
        "excluded_tags": ["sql_construction", "command_execution", "source", "sink"],
        "enabled_sast_tools": ["pip-audit", "safety"],
        "query_expansions": [
            "requirements vulnerable package",
            "dependency advisory affected version",
            "package manifest vulnerable dependency",
        ],
    },
    "native_cve": {
        "cwe_ids": [],
        "search_focus": [
            "crash_site",
            "sanitizer_reports",
            "pointer_lifetime",
            "state_transitions",
            "error_paths",
        ],
        "preferred_tags": ["sanitizer", "source", "sink", "cross_boundary"],
        "excluded_tags": ["dependency"],
        "enabled_sast_tools": [],
        "query_expansions": [
            "sanitizer crash stack trace",
            "segmentation fault null dereference",
            "use after free pointer lifetime",
            "crash site source level cve",
        ],
    },
    "generic_security": {
        "cwe_ids": [],
        "search_focus": ["input_boundaries", "security_sensitive_operations", "known_vuln_patterns"],
        "preferred_tags": ["input_boundary", "source", "sink"],
        "excluded_tags": [],
        "enabled_sast_tools": ["semgrep", "bandit", "pip-audit", "safety"],
        "query_expansions": ["security sensitive input to sink", "unsafe execution deserialization auth dependency"],
    },
}


class TaskIntentResolver:
    """Resolve a user task into a task-focused retrieval and verification intent."""

    def resolve(self, task: str) -> TaskIntent:
        normalized = task.strip()
        lowered = normalized.lower()
        family = self._detect_family(lowered)
        profile = _PROFILE_DEFAULTS[family]
        cwe_ids = list(profile["cwe_ids"])
        cve_ids = self._extract_ids(lowered, prefix="cve")
        explicit_cwes = self._extract_ids(lowered, prefix="cwe")
        if explicit_cwes:
            cwe_ids = explicit_cwes
        if family == "dependency_cve" and cve_ids and "dependency" not in profile["preferred_tags"]:
            profile = {
                **profile,
                "preferred_tags": [*profile["preferred_tags"], "dependency"],
            }
        metadata: dict[str, object] = {"original_task": normalized}
        if family == "native_cve":
            metadata["crash_sites"] = self._extract_crash_sites(normalized)
        return TaskIntent(
            vulnerability_family=family,
            cwe_ids=cwe_ids,
            cve_ids=cve_ids,
            search_focus=list(profile["search_focus"]),
            preferred_tags=list(profile["preferred_tags"]),
            excluded_tags=list(profile["excluded_tags"]),
            enabled_sast_tools=list(profile["enabled_sast_tools"]),
            query_expansions=self._build_query_expansions(normalized, family, list(profile["query_expansions"])),
            max_iterations=3 if family in {"xss", "sqli", "command_injection", "native_cve"} else 2,
            metadata=metadata,
        )

    def _detect_family(self, lowered: str) -> str:
        if any(token in lowered for token in ["xss", "cross site scripting", "dangerouslysetinnerhtml", "innerhtml"]):
            return "xss"
        if any(token in lowered for token in ["sql injection", "sqli", "sqli", "raw query", "sql запрос"]):
            return "sqli"
        if any(token in lowered for token in ["command injection", "os.system", "subprocess", "shell true", "shell=true"]):
            return "command_injection"
        if self._looks_like_dependency_cve(lowered):
            return "dependency_cve"
        if self._looks_like_native_cve(lowered):
            return "native_cve"
        return "generic_security"

    def _extract_ids(self, lowered: str, *, prefix: str) -> list[str]:
        matches = re.findall(rf"{prefix}-\d+(?:-\d+)?", lowered, flags=re.IGNORECASE)
        return [match.upper() for match in matches]

    def _build_query_expansions(self, task: str, family: str, base_queries: list[str]) -> list[str]:
        queries = [task] if task else []
        queries.extend(base_queries)
        if family in {"dependency_cve", "native_cve"}:
            queries.extend(self._extract_ids(task.lower(), prefix="cve"))
        else:
            queries.extend(self._extract_ids(task.lower(), prefix="cwe"))
        return list(dict.fromkeys(query for query in queries if query))

    def _extract_crash_sites(self, task: str) -> list[dict[str, object]]:
        """Pull crash-site anchors out of a task description.

        Three patterns are recognised, in order of specificity:

        * ``[in <symbol>] <file>:<line>[:<col>]`` — the legacy strict form.
          Always preferred when both file and line are present.
        * ``SUMMARY: <Sanitizer>: <kind> <file>[:<line>] in <symbol>`` and
          ``<file>[:<line>] in <symbol>`` — common in ASAN/UBSan reports
          where the line is sometimes elided (e.g. ``flush_ref_samples`` or
          ``lha_crc16 archive_read_support_format_lha.c in lha_crc16``).
        * ``in <symbol> <file>`` — typical sanitizer stack-frame form when
          the binary path resolves to a function symbol but the source
          line was not symbolised.

        For all three we emit a record ``{file_path, line, symbol}`` where
        ``line`` is ``None`` when no source line was extractable.  The
        verification gate's ``_crash_site_matches_candidate`` already
        accepts ``line=None`` as a file-level locality match for native
        CVEs, so the lineless entries are useful for confirmation even
        when the trace pipeline cannot pin a specific row.
        """
        sites: list[dict[str, object]] = []
        # Track ``(file_lower, line_or_None, symbol)`` so multiple lineless
        # mentions of the same (file, symbol) collapse into a single entry
        # while preserving distinct ``file:line`` rows.
        seen: set[tuple[str, object, str]] = set()

        def _normalize_path(file_path: str) -> str:
            """Light path canonicalisation that preserves absolute roots.

            We only strip an explicit ``"./"`` prefix; ``str.lstrip("./")``
            would also chew through every leading ``.``/``/`` character and
            silently turn ASAN paths like ``/src/njs/...`` into
            ``src/njs/...``, which then breaks dedup against the structured
            anchors that keep the leading slash.
            """
            normalized = file_path.replace("\\", "/").strip()
            if normalized.startswith("./"):
                normalized = normalized[2:]
            return normalized

        def _push(file_path: str, line: int | None, symbol: str) -> None:
            normalized_path = _normalize_path(file_path)
            if not normalized_path:
                return
            symbol_clean = (symbol or "").strip()
            key = (normalized_path.lower(), line, symbol_clean)
            if key in seen:
                return
            seen.add(key)
            sites.append({"file_path": normalized_path, "line": line, "symbol": symbol_clean})

        # 1) Strict ``file:line`` form (file + line, optional leading symbol).
        precise_pattern = re.compile(
            r"(?:\bin\s+(?P<symbol>[A-Za-z_][\w:.$~<>-]*)\s+)?"
            rf"(?P<file>(?:[A-Za-z]:)?[^\s:]+?\.{_NATIVE_SOURCE_EXTENSION_RE}):"
            r"(?P<line>\d+)",
            flags=re.IGNORECASE,
        )
        for match in precise_pattern.finditer(task):
            file_path = match.group("file")
            try:
                line: int | None = int(match.group("line"))
            except (TypeError, ValueError):
                line = None
            symbol = match.group("symbol") or ""
            if not symbol:
                suffix = task[match.end() : match.end() + 120]
                symbol_match = re.search(r"\bin\s+([A-Za-z_][\w:.$~<>-]*)", suffix)
                if symbol_match:
                    symbol = symbol_match.group(1)
            _push(file_path, line, symbol)

        # 2) Sanitizer ``SUMMARY:`` + lineless ``<file> in <symbol>`` form.
        #    Anchored via the ``in <symbol>`` tail so we don't pick up every
        #    mention of a header file in unrelated paragraphs.
        lineless_file_in_symbol = re.compile(
            rf"(?P<file>(?:[A-Za-z]:)?[^\s:()]+?\.{_NATIVE_SOURCE_EXTENSION_RE})"
            r"(?:[: ]+\d+)?"  # tolerate stray ``:line`` already captured above
            r"\s+in\s+(?P<symbol>[A-Za-z_][\w:.$~<>-]*)",
            flags=re.IGNORECASE,
        )
        for match in lineless_file_in_symbol.finditer(task):
            file_path = match.group("file")
            symbol = (match.group("symbol") or "").strip()
            # The strict pattern already emitted the ``:line`` form when
            # available; only fall back to a lineless record if no precise
            # entry covers this (file, symbol) yet.
            normalized_match = _normalize_path(file_path).lower()
            if any(
                _normalize_path(str(site.get("file_path", ""))).lower() == normalized_match
                and (site.get("symbol") or "") == symbol
                and site.get("line") is not None
                for site in sites
            ):
                continue
            _push(file_path, None, symbol)

        # 3) ASAN stack-frame ``in <symbol> <file>`` form (no line).  Bound
        #    the symbol → file gap to a small window so we don't span
        #    paragraphs.  The look-ahead limits how greedy the symbol
        #    capture is when the next token is a typical ASAN delimiter.
        symbol_first_pattern = re.compile(
            r"\bin\s+(?P<symbol>[A-Za-z_][\w:.$~<>-]*)\s+"
            rf"(?P<file>(?:[A-Za-z]:)?[^\s:()]+?\.{_NATIVE_SOURCE_EXTENSION_RE})"
            r"(?![\w.\-])",
            flags=re.IGNORECASE,
        )
        for match in symbol_first_pattern.finditer(task):
            file_path = match.group("file")
            symbol = (match.group("symbol") or "").strip()
            normalized_match = _normalize_path(file_path).lower()
            if any(
                _normalize_path(str(site.get("file_path", ""))).lower() == normalized_match
                and (site.get("symbol") or "") == symbol
                for site in sites
            ):
                continue
            _push(file_path, None, symbol)

        return sites

    def _looks_like_dependency_cve(self, lowered: str) -> bool:
        dependency_tokens = [
            "dependency",
            "dependencies",
            "manifest",
            "requirements.txt",
            "pyproject.toml",
            "setup.py",
            "package-lock",
            "poetry.lock",
            "pip-audit",
            "safety",
            "advisory",
        ]
        return any(token in lowered for token in dependency_tokens)

    def _looks_like_native_cve(self, lowered: str) -> bool:
        native_tokens = [
            "addresssanitizer",
            "undefinedbehaviorsanitizer",
            "sanitizer report",
            "stack dump",
            "stack trace",
            "segv",
            "segmentation fault",
            "null deref",
            "null dereference",
            "null pointer",
            "use-after-free",
            "heap-buffer-overflow",
            "read memory access",
            "write memory access",
            "crash",
        ]
        source_tokens = [".c:", ".cc:", ".cpp:", ".cxx:", "src/", "function "]
        if any(token in lowered for token in native_tokens):
            return True
        return "cve" in lowered and any(token in lowered for token in source_tokens)


def merge_anchor_crash_sites(
    intent: TaskIntent, anchors: Iterable[CrashAnchor]
) -> TaskIntent:
    """Augment ``intent.metadata['crash_sites']`` with extracted crash anchors.

    The intent resolver only sees the raw task text so it parses crash
    frames from regex matches.  The agent layer additionally extracts
    structured :class:`CrashAnchor` objects from ASAN dumps via
    ``_extract_crash_anchors`` and feeds them into the trace pipeline.
    Without this helper, the verification gate's ``has_metadata_crash_site``
    check sees only the regex-derived sites and misses anchors when the
    task carries the dump in a format the regex cannot parse.

    Behaviour:

    * Only applies for ``native_cve`` intents (other families don't use
      ``crash_sites`` for confirmation).
    * Mutates and returns the same intent so callers can chain.
    * Preserves existing entries; new entries are appended only when
      ``(file_path, line, symbol)`` is not already present.
    * Anchors with empty ``file_path`` are dropped (defensive — should
      not happen for valid anchors).
    """
    if intent.vulnerability_family != "native_cve":
        return intent

    metadata = intent.metadata
    raw_existing = metadata.get("crash_sites") if isinstance(metadata, dict) else None
    existing: list[dict[str, object]] = list(raw_existing) if isinstance(raw_existing, list) else []
    seen: set[tuple[str, object, str]] = set()
    for site in existing:
        if not isinstance(site, dict):
            continue
        file_lower = str(site.get("file_path", "")).replace("\\", "/").lower()
        if not file_lower:
            continue
        seen.add((file_lower, site.get("line"), str(site.get("symbol") or "")))

    for anchor in anchors:
        file_path = (anchor.file_path or "").strip()
        if not file_path:
            continue
        key = (
            file_path.replace("\\", "/").lower(),
            anchor.line if anchor.line > 0 else None,
            (anchor.symbol or "").strip(),
        )
        if key in seen:
            continue
        seen.add(key)
        existing.append(
            {
                "file_path": file_path.replace("\\", "/"),
                "line": anchor.line if anchor.line > 0 else None,
                "symbol": (anchor.symbol or "").strip(),
            }
        )

    if not isinstance(metadata, dict):
        intent.metadata = {"crash_sites": existing}
    else:
        metadata["crash_sites"] = existing
    return intent
