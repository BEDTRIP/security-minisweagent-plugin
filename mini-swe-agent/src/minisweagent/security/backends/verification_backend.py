"""Verification policy hints and deterministic helpers extracted from VerificationSubagent.

The LLM-driven VerificationSubagent uses these as informational tools.
All final judgments (confirmed / rejected / need_more_context) are made
by the LLM; this module provides factual policy hints and evidence views.
"""

from __future__ import annotations

from typing import Any

from minisweagent.security.models import (
    CandidateLocation,
    SecurityEvidence,
    SecurityFinding,
    TaskIntent,
    TraceResult,
    VerificationResult,
)

_FIX_PATTERNS: dict[str, list[str]] = {
    "xss": [
        "Escape output before rendering.",
        "Avoid unsafe HTML rendering APIs.",
        "Validate allowed HTML if rich content is required.",
    ],
    "sqli": [
        "Use parameterized SQL queries.",
        "Avoid string interpolation in queries.",
        "Move query construction away from user-controlled values.",
    ],
    "command_injection": [
        "Avoid shell=True.",
        "Pass subprocess arguments as a list.",
        "Validate and allowlist command inputs.",
    ],
    "dependency_cve": [
        "Upgrade the affected dependency.",
        "Pin a patched version range.",
        "Re-run dependency audit after the upgrade.",
    ],
    "native_cve": [
        "Guard invalid pointer or state transitions before dereference.",
        "Preserve object lifetime and ownership across async or callback boundaries.",
        "Reproduce the crash before and after the fix with sanitizer-enabled checks.",
    ],
    "generic_security": [
        "Harden the risky boundary.",
        "Add validation and safer APIs.",
        "Verify with a focused regression test.",
    ],
}

_FAMILY_POLICY: dict[str, dict[str, object]] = {
    "xss": {
        "confirmation_requires": [
            "Source-like input node (user-controlled data entering the path).",
            "Sink-like rendering or HTML-injection operation.",
            "Absence of sufficient output escaping or sanitization.",
        ],
        "key_tags": ["input_boundary", "source", "sink", "cross_boundary"],
        "key_markers": ["html", "render", "template", "innerhtml", "dangerouslysetinnerhtml"],
        "rejection_indicators": ["autoescaping enabled", "html.escape", "markupsafe"],
    },
    "sqli": {
        "confirmation_requires": [
            "SQL query construction with user-controlled input.",
            "Direct string formatting or concatenation into a query.",
            "No parameterized query or ORM call.",
        ],
        "key_tags": ["sql_construction", "source", "sink", "input_boundary"],
        "key_markers": ["sql", "execute(", "cursor", "query", "raw("],
        "rejection_indicators": ["parameterized", "prepared statement", "?", "%s"],
    },
    "command_injection": {
        "confirmation_requires": [
            "Shell command execution with user-controlled input.",
            "shell=True or os.system with unvalidated input.",
            "No allowlist validation of command arguments.",
        ],
        "key_tags": ["command_execution", "source", "sink", "cross_boundary"],
        "key_markers": ["subprocess", "os.system", "shell", "popen"],
        "rejection_indicators": ["shlex.quote", "shlex.split", "allowlist"],
    },
    "dependency_cve": {
        "confirmation_requires": [
            "A vulnerable package version is listed in the manifest.",
            "SAST tools (pip-audit or safety) reported the advisory.",
        ],
        "key_tags": ["dependency"],
        "key_markers": ["requirements", "setup.py", "pyproject.toml"],
        "rejection_indicators": ["patched", ">=fixed_version"],
    },
    "native_cve": {
        "confirmation_requires": [
            "A source-level crash site or memory-safety failure is tied to the candidate.",
            "Sanitizer, stack-trace, or crash evidence points at the same file/symbol/path.",
            "The candidate explains the invalid state transition, missing guard, or unsafe dereference.",
        ],
        "key_tags": ["sanitizer", "source", "sink", "cross_boundary"],
        "key_markers": [
            "addresssanitizer",
            "undefinedbehaviorsanitizer",
            "segv",
            "segmentation fault",
            "null dereference",
            "use-after-free",
            "stack trace",
        ],
        "rejection_indicators": ["requirements.txt", "pyproject.toml", "pip-audit", "safety"],
    },
    "generic_security": {
        "confirmation_requires": [
            "A clear input boundary that reaches a sensitive operation.",
            "Absence of adequate protective controls.",
        ],
        "key_tags": ["input_boundary", "source", "sink"],
        "key_markers": [],
        "rejection_indicators": [],
    },
}


class VerificationPolicyHints:
    """Deterministic verification helpers used as informational tools by the LLM."""

    def get_fix_patterns(self, family: str) -> list[str]:
        """Return the recommended fix patterns for a vulnerability family."""
        return _FIX_PATTERNS.get(family, _FIX_PATTERNS["generic_security"])

    def family_policy_summary(self, family: str) -> str:
        """Return a human-readable policy summary for the LLM to reason over."""
        policy = _FAMILY_POLICY.get(family, _FAMILY_POLICY["generic_security"])
        lines = [f"Verification policy for '{family}':"]
        lines.append("Confirmation requires ALL of:")
        for item in policy["confirmation_requires"]:  # type: ignore[union-attr]
            lines.append(f"  - {item}")
        lines.append("Key signal tags: " + ", ".join(policy["key_tags"]))  # type: ignore[arg-type]
        if policy["key_markers"]:
            lines.append("Key code markers: " + ", ".join(policy["key_markers"]))  # type: ignore[arg-type]
        if policy["rejection_indicators"]:
            lines.append("Rejection indicators (protections): " + ", ".join(policy["rejection_indicators"]))  # type: ignore[arg-type]
        return "\n".join(lines)

    def matches_family(
        self,
        intent: TaskIntent,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        task: str = "",
    ) -> bool:
        """Heuristic check whether evidence matches the requested vulnerability family."""
        family = intent.vulnerability_family
        trace_tags = {tag for h in related_rag_hits for tag in h.tags}
        trace_tags.update(tag for a in related_alerts for tag in a.tags)
        evidence_text = self._evidence_text(trace_result, related_alerts, related_rag_hits, task=task)
        if family == "xss":
            return bool({"sink", "input_boundary", "source"} & trace_tags) or any(
                m in evidence_text for m in ["html", "render", "template", "innerhtml"]
            )
        if family == "sqli":
            return (
                bool({"sql_construction", "sink"} & trace_tags)
                or "sql" in evidence_text
                or "execute(" in evidence_text
            )
        if family == "command_injection":
            return bool({"command_execution", "sink"} & trace_tags) or any(
                m in evidence_text for m in ["subprocess", "os.system", "shell", "popen"]
            )
        if family == "dependency_cve":
            return bool({"dependency"} & trace_tags) or any(
                a.tool in {"pip-audit", "safety"} for a in related_alerts
            )
        if family == "native_cve":
            native_markers = [
                "addresssanitizer",
                "undefinedbehaviorsanitizer",
                "segv",
                "segmentation fault",
                "null dereference",
                "null pointer",
                "use-after-free",
                "heap-buffer-overflow",
                "stack trace",
                "stack dump",
                "read memory access",
                "write memory access",
            ]
            return bool({"sanitizer", "source", "sink"} & trace_tags) or any(
                marker in evidence_text for marker in native_markers
            )
        return True

    def confirmation_requirements(
        self,
        candidate: CandidateLocation,
        intent: TaskIntent,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        task: str = "",
    ) -> dict[str, Any]:
        """Return structured requirements for whether a candidate is confirmable."""
        evidence_text = self._evidence_text(trace_result, related_alerts, related_rag_hits, task=task)
        has_trace = trace_result is not None
        has_source = bool(trace_result and trace_result.source_nodes)
        has_sink = bool(trace_result and trace_result.sink_nodes)
        has_edge = bool(trace_result and trace_result.trace_edges)
        trace_complete = bool(trace_result and trace_result.trace_status == "complete")
        has_protection = bool(trace_result and trace_result.protection_nodes)
        family_match = bool(
            self.matches_family(intent, trace_result, related_alerts, related_rag_hits, task=task)
            if trace_result or intent.vulnerability_family == "native_cve"
            else False
        )
        has_metadata_crash_site = self._crash_site_matches_candidate(
            candidate,
            intent.metadata.get("crash_sites"),
        )
        if intent.vulnerability_family == "native_cve" and has_metadata_crash_site:
            family_match = True
        has_candidate_locality = bool(
            trace_result
            and any(self._node_matches_candidate(candidate, node) for node in trace_result.trace_nodes)
        ) or any(self._evidence_matches_candidate(candidate, hit) for hit in related_rag_hits) or any(
            self._finding_matches_candidate(candidate, alert) for alert in related_alerts
        ) or self._text_matches_candidate_location(
            candidate,
            evidence_text,
        ) or has_metadata_crash_site
        has_crash_alignment = (
            self._has_native_crash_alignment(
                candidate,
                trace_result,
                related_alerts,
                related_rag_hits,
                evidence_text=evidence_text,
            )
            or has_metadata_crash_site
        )

        missing_requirements: list[str] = []
        if intent.vulnerability_family == "native_cve":
            if not family_match:
                missing_requirements.append(f"Evidence does not match `{intent.vulnerability_family}`.")
            if not has_candidate_locality:
                missing_requirements.append("Crash evidence is not tied to the candidate location.")
            if not has_crash_alignment:
                missing_requirements.append("Missing sanitizer or crash alignment for this candidate.")
        else:
            if not has_trace:
                missing_requirements.append("Missing trace evidence.")
            if has_trace and not trace_complete:
                missing_requirements.append("Trace is not complete.")
            if has_trace and not has_source:
                missing_requirements.append("Missing source node.")
            if has_trace and not has_sink:
                missing_requirements.append("Missing sink node.")
            if has_trace and not has_edge:
                missing_requirements.append("Missing trace edge or path signal.")
            if trace_result and not family_match:
                missing_requirements.append(f"Evidence does not match `{intent.vulnerability_family}`.")

        return {
            "has_trace": has_trace,
            "trace_complete": trace_complete,
            "has_source": has_source,
            "has_sink": has_sink,
            "has_edge": has_edge,
            "has_protection": has_protection,
            "family_match": family_match,
            "has_candidate_locality": has_candidate_locality,
            "has_crash_alignment": has_crash_alignment,
            "has_metadata_crash_site": has_metadata_crash_site,
            "missing_requirements": missing_requirements,
            "confirmable": not missing_requirements and not has_protection,
        }

    def build_need_more_context_result(
        self,
        candidate_id: str,
        candidate: CandidateLocation,
        intent: TaskIntent,
        reasons: list[str],
        followup_queries: list[str] | None = None,
    ) -> VerificationResult:
        """Build a standard need_more_context result."""
        return VerificationResult(
            candidate_id=candidate_id,
            location=candidate,
            status="need_more_context",
            confidence=0.45,
            explanation="More context is required to confirm a complete source-to-sink path for this candidate.",
            followup_queries=followup_queries or [f"Expand source-to-sink trace for {candidate.file_path}"],
            additional_alert_requests=intent.enabled_sast_tools[:1],
            recommended_fix_patterns=[],
            supporting_reasons=reasons,
        )

    def evidence_summary(
        self,
        candidate_id: str,
        candidate: CandidateLocation,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        intent: TaskIntent,
        task: str = "",
    ) -> str:
        """Build a concise evidence summary for the LLM to reason over."""
        lines = [f"Evidence summary for candidate {candidate_id}:"]
        if trace_result:
            lines.append(f"Trace status: {trace_result.trace_status} (confidence {trace_result.trace_confidence:.2f})")
            lines.append(f"Source nodes: {len(trace_result.source_nodes)}")
            lines.append(f"Sink nodes: {len(trace_result.sink_nodes)}")
            lines.append(f"Protection nodes: {len(trace_result.protection_nodes)}")
            if trace_result.missing_links:
                lines.append("Missing links: " + "; ".join(trace_result.missing_links))
        else:
            lines.append("No trace available.")
        lines.append(f"SAST alerts: {len(related_alerts)}")
        lines.append(f"RAG hits: {len(related_rag_hits)}")
        requirements = self.confirmation_requirements(
            candidate,
            intent,
            trace_result,
            related_alerts,
            related_rag_hits,
            task=task,
        )
        lines.append(f"Heuristic family match ({intent.vulnerability_family}): {requirements['family_match']}")
        lines.append(f"Confirmable under hard gates: {requirements['confirmable']}")
        if requirements["missing_requirements"]:
            lines.append("Missing requirements: " + "; ".join(requirements["missing_requirements"]))
        return "\n".join(lines)

    def _evidence_text(
        self,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        *,
        task: str = "",
    ) -> str:
        trace_nodes = trace_result.trace_nodes if trace_result else []
        return " ".join(
            [
                task.lower(),
                *(n.summary.lower() for n in trace_nodes),
                *(h.summary.lower() for h in related_rag_hits),
                *(h.file_path.lower() for h in related_rag_hits if h.file_path),
                *(h.symbol.lower() for h in related_rag_hits if h.symbol),
                *(h.snippet.lower() for h in related_rag_hits if h.snippet),
                *(a.title.lower() for a in related_alerts),
                *(a.file_path.lower() for a in related_alerts if a.file_path),
                *(a.description.lower() for a in related_alerts if a.description),
            ]
        )

    def _has_native_crash_alignment(
        self,
        candidate: CandidateLocation,
        trace_result: TraceResult | None,
        related_alerts: list[SecurityFinding],
        related_rag_hits: list[SecurityEvidence],
        *,
        evidence_text: str,
    ) -> bool:
        native_markers = [
            "addresssanitizer",
            "undefinedbehaviorsanitizer",
            "segv",
            "segmentation fault",
            "null dereference",
            "null pointer",
            "use-after-free",
            "heap-buffer-overflow",
            "stack trace",
            "stack dump",
            "read memory access",
            "write memory access",
        ]
        has_crash_signal = any(marker in evidence_text for marker in native_markers)
        if not has_crash_signal:
            return False
        if trace_result and any(self._node_matches_candidate(candidate, node) for node in trace_result.trace_nodes):
            return True
        if any(self._evidence_matches_candidate(candidate, hit) for hit in related_rag_hits):
            return True
        if any(self._finding_matches_candidate(candidate, alert) for alert in related_alerts):
            return True
        return self._text_matches_candidate_location(candidate, evidence_text)

    def _node_matches_candidate(self, candidate: CandidateLocation, node: Any) -> bool:
        return self._location_matches_candidate(
            candidate,
            file_path=getattr(node, "file_path", ""),
            symbol=getattr(node, "symbol", ""),
            line_start=getattr(node, "line_start", None),
            line_end=getattr(node, "line_end", None),
        )

    def _evidence_matches_candidate(self, candidate: CandidateLocation, evidence: SecurityEvidence) -> bool:
        return self._location_matches_candidate(
            candidate,
            file_path=evidence.file_path,
            symbol=evidence.symbol,
            line_start=evidence.line_start,
            line_end=evidence.line_end,
        )

    def _finding_matches_candidate(self, candidate: CandidateLocation, finding: SecurityFinding) -> bool:
        return self._location_matches_candidate(
            candidate,
            file_path=finding.file_path,
            symbol="",
            line_start=finding.line,
            line_end=finding.line,
        )

    def _location_matches_candidate(
        self,
        candidate: CandidateLocation,
        *,
        file_path: str,
        symbol: str,
        line_start: int | None,
        line_end: int | None,
    ) -> bool:
        candidate_file = candidate.file_path.lower().replace("\\", "/").lstrip("./")
        other_file = (file_path or "").lower().replace("\\", "/").lstrip("./")
        if candidate_file and other_file and not (
            candidate_file == other_file
            or candidate_file.endswith(f"/{other_file}")
            or other_file.endswith(f"/{candidate_file}")
        ):
            return False
        if candidate.symbol and symbol and candidate.symbol == symbol:
            return True
        if candidate.line_start is None or line_start is None:
            return bool(candidate_file and other_file and candidate_file == other_file)
        candidate_end = candidate.line_end or candidate.line_start
        other_end = line_end or line_start
        return not (other_end < candidate.line_start or line_start > candidate_end)

    def _crash_site_matches_candidate(self, candidate: CandidateLocation, crash_sites: Any) -> bool:
        if not isinstance(crash_sites, list):
            return False
        for site in crash_sites:
            if not isinstance(site, dict):
                continue
            if self._location_matches_candidate(
                candidate,
                file_path=str(site.get("file_path") or ""),
                symbol=str(site.get("symbol") or ""),
                line_start=self._safe_int(site.get("line")),
                line_end=self._safe_int(site.get("line")),
            ):
                return True
        return False

    def _safe_int(self, value: Any) -> int | None:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _text_matches_candidate_location(self, candidate: CandidateLocation, text: str) -> bool:
        normalized_text = text.lower().replace("\\", "/")
        candidate_file = candidate.file_path.lower().replace("\\", "/").lstrip("./")
        if not candidate_file:
            return False

        file_index = normalized_text.find(candidate_file)
        file_matches = file_index >= 0
        symbol_matches = bool(candidate.symbol and candidate.symbol.lower() in normalized_text)
        if not file_matches and not symbol_matches:
            return False

        if candidate.line_start is None:
            return file_matches or symbol_matches

        # File + symbol both present in evidence text is already what we
        # accept as locality for trace nodes / RAG hits / SAST findings via
        # ``_location_matches_candidate``: a matching symbol is treated as
        # an early "yes" without requiring line proximity.  Mirror that here
        # so sanitizer dumps that elide ``:line`` (e.g. ASAN frames printed
        # as ``in <symbol> (binary+offset)`` or SUMMARY rows of the form
        # ``<file.c> in <symbol>``) are not artificially demoted to
        # ``need_more_context`` despite carrying strong locality evidence.
        if file_matches and symbol_matches:
            return True

        candidate_end = candidate.line_end or candidate.line_start
        candidate_lines = range(max(1, candidate.line_start - 3), candidate_end + 4)
        if file_matches:
            location_window = normalized_text[file_index : file_index + len(candidate_file) + 80]
            if any(f":{line}" in location_window for line in candidate_lines):
                return True

        return symbol_matches and any(str(line) in normalized_text for line in candidate_lines)
