"""Data models for the refactored security orchestration stack."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

CandidateStatus = Literal["pending", "pending_recheck", "confirmed", "rejected", "need_more_context", "superseded"]
RunMode = Literal["fresh_scan", "focused_recheck", "expand_scope", "fix_and_reverify"]
TraceStatus = Literal["complete", "partial", "broken"]
VerificationStatus = Literal["confirmed", "rejected", "need_more_context"]
StopKind = Literal["source", "transform", "boundary", "sink", "sanitizer", "validator", "unknown"]


class SecurityChunkTag(StrEnum):
    INPUT_BOUNDARY = "input_boundary"
    AUTH = "auth"
    DESERIALIZATION = "deserialization"
    COMMAND_EXECUTION = "command_execution"
    SQL_CONSTRUCTION = "sql_construction"
    FILESYSTEM = "filesystem"
    CRYPTO = "crypto"
    SECRET = "secret"
    NETWORK = "network"
    DEPENDENCY = "dependency"
    SANITIZER = "sanitizer"
    VALIDATOR = "validator"
    SOURCE = "source"
    SINK = "sink"
    CROSS_BOUNDARY = "cross_boundary"


class SecurityEvidence(BaseModel):
    source: str
    kind: str
    summary: str
    file_path: str = ""
    symbol: str = ""
    line_start: int | None = None
    line_end: int | None = None
    snippet: str = ""
    score: float = 0.0
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def location_key(self) -> str:
        return f"{self.file_path}:{self.symbol}:{self.line_start}:{self.kind}:{self.summary}"


class SecurityFinding(BaseModel):
    tool: str
    rule_id: str
    title: str
    severity: str = "warning"
    confidence: float = 0.5
    description: str = ""
    cwe: str | None = None
    cve_hint: str | None = None
    file_path: str = ""
    line: int | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    fix_hints: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def location_key(self) -> str:
        return f"{self.file_path}:{self.line}:{self.rule_id}"


class SecuritySubagentResult(BaseModel):
    subagent: str
    summary: str = ""
    evidence: list[SecurityEvidence] = Field(default_factory=list)
    finding_candidates: list[SecurityFinding] = Field(default_factory=list)
    confidence: float = 0.0
    fix_hints: list[str] = Field(default_factory=list)
    source_refs: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityGraphNode(BaseModel):
    id: str
    node_type: str
    label: str
    file_path: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityGraphEdge(BaseModel):
    source_id: str
    target_id: str
    relationship_type: str
    weight: float = 1.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class PatchProposal(BaseModel):
    title: str
    rationale: str
    remediation_pattern: str
    file_path: str = ""
    suggested_changes: list[str] = Field(default_factory=list)
    confidence: float = 0.5
    metadata: dict[str, Any] = Field(default_factory=dict)


class TaskIntent(BaseModel):
    vulnerability_family: str = "generic_security"
    cwe_ids: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    search_focus: list[str] = Field(default_factory=list)
    preferred_tags: list[str] = Field(default_factory=list)
    excluded_tags: list[str] = Field(default_factory=list)
    enabled_sast_tools: list[str] = Field(default_factory=list)
    query_expansions: list[str] = Field(default_factory=list)
    max_iterations: int = 2
    metadata: dict[str, Any] = Field(default_factory=dict)


class IndexStatus(BaseModel):
    exists: bool = False
    created: bool = False
    updated: bool = False
    indexed_files: int = 0
    stale_files: int = 0
    changed_files: list[str] = Field(default_factory=list)
    snapshot_path: str = ""
    backend: str = "metadata_snapshot"
    metadata: dict[str, Any] = Field(default_factory=dict)


class CandidateLocation(BaseModel):
    file_path: str
    symbol: str = ""
    line_start: int | None = None
    line_end: int | None = None
    confidence: float = 0.0
    source_signals: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CrashAnchor(BaseModel):
    """A single crash-site anchor extracted from a sanitizer / stack-trace report.

    Used to narrow retrieval candidate windows and to give the trace LLM an
    explicit pointer to the exact line that triggered the bug.
    """

    file_path: str
    line: int
    column: int | None = None
    symbol: str = ""
    frame: int | None = None
    severity: str = ""
    source: str = "asan"
    raw: str = ""


class TraceNode(BaseModel):
    node_id: str
    kind: StopKind = "unknown"
    file_path: str = ""
    symbol: str = ""
    line_start: int | None = None
    line_end: int | None = None
    summary: str = ""
    code_context: str = ""
    risk_note: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class TraceEdge(BaseModel):
    source_id: str
    target_id: str
    relationship: str
    confidence: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class CandidateHistoryEvent(BaseModel):
    iteration: int = 0
    stage: str
    event: str
    reason: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class CandidateArtifactRefs(BaseModel):
    alert_refs: list[str] = Field(default_factory=list)
    rag_hit_refs: list[str] = Field(default_factory=list)
    trace_refs: list[str] = Field(default_factory=list)
    extra_refs: list[str] = Field(default_factory=list)


class TraceRequest(BaseModel):
    project_root: str
    task: str
    intent: TaskIntent
    candidate_id: str
    candidate: CandidateLocation
    candidate_alerts: list[SecurityFinding] = Field(default_factory=list)
    candidate_rag_hits: list[SecurityEvidence] = Field(default_factory=list)
    candidate_evidence_refs: list[str] = Field(default_factory=list)
    crash_anchors: list[CrashAnchor] = Field(default_factory=list)
    trace_scope: str = "candidate_neighborhood"
    max_trace_hops: int = 6
    previous_trace: TraceResult | None = None


class TraceResult(BaseModel):
    candidate_id: str
    trace_status: TraceStatus = "broken"
    trace_confidence: float = 0.0
    trace_chain: list[TraceNode] = Field(default_factory=list)
    trace_nodes: list[TraceNode] = Field(default_factory=list)
    trace_edges: list[TraceEdge] = Field(default_factory=list)
    source_nodes: list[TraceNode] = Field(default_factory=list)
    sink_nodes: list[TraceNode] = Field(default_factory=list)
    protection_nodes: list[TraceNode] = Field(default_factory=list)
    risk_notes_by_node: dict[str, str] = Field(default_factory=dict)
    missing_links: list[str] = Field(default_factory=list)
    followup_trace_queries: list[str] = Field(default_factory=list)
    refined_candidate: CandidateLocation | None = None
    artifact_refs: CandidateArtifactRefs = Field(default_factory=CandidateArtifactRefs)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RetrievalResult(BaseModel):
    alerts: list[SecurityFinding] = Field(default_factory=list)
    rag_hits: list[SecurityEvidence] = Field(default_factory=list)
    correlated_candidates: list[CandidateLocation] = Field(default_factory=list)
    top_locations: list[CandidateLocation] = Field(default_factory=list)
    coverage_gaps: list[str] = Field(default_factory=list)
    new_candidates: list[CandidateLocation] = Field(default_factory=list)
    candidate_updates: dict[str, dict[str, Any]] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class VerificationResult(BaseModel):
    candidate_id: str
    location: CandidateLocation
    status: VerificationStatus = "need_more_context"
    confidence: float = 0.0
    explanation: str = ""
    followup_queries: list[str] = Field(default_factory=list)
    additional_alert_requests: list[str] = Field(default_factory=list)
    recommended_fix_patterns: list[str] = Field(default_factory=list)
    supporting_reasons: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CandidateState(BaseModel):
    candidate: CandidateLocation
    status: CandidateStatus = "pending"
    current_confidence: float = 0.0
    source_signals: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    alerts: list[SecurityFinding] = Field(default_factory=list)
    rag_hits: list[SecurityEvidence] = Field(default_factory=list)
    trace_result: TraceResult | None = None
    trace_confidence: float = 0.0
    trace_missing_links: list[str] = Field(default_factory=list)
    retrieval_iterations: int = 0
    trace_iterations: int = 0
    verification_iterations: int = 0
    last_verification_result: VerificationResult | None = None
    followup_queries: list[str] = Field(default_factory=list)
    additional_alert_requests: list[str] = Field(default_factory=list)
    recommended_fix_patterns: list[str] = Field(default_factory=list)
    explanation: str = ""
    superseded_by: str | None = None
    artifact_refs: CandidateArtifactRefs = Field(default_factory=CandidateArtifactRefs)
    history: list[CandidateHistoryEvent] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RunRequest(BaseModel):
    run_mode: RunMode = "fresh_scan"
    project_root: str
    task: str
    intent: TaskIntent
    seed_candidates: list[str] = Field(default_factory=list)
    previous_run_context: dict[str, Any] | None = None
    candidate_scope: str = "all"
    max_iterations: int = 2
    crash_anchors: list[CrashAnchor] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FinalSecurityReport(BaseModel):
    task: str
    intent: TaskIntent
    index_status: IndexStatus
    suspicious_locations: list[CandidateLocation] = Field(default_factory=list)
    actionable_locations: list[CandidateLocation] = Field(default_factory=list)
    verification_results: list[VerificationResult] = Field(default_factory=list)
    unresolved_items: list[CandidateLocation] = Field(default_factory=list)
    remediation_summary: list[str] = Field(default_factory=list)
    candidate_states: dict[str, CandidateState] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def analysis_degraded(self) -> bool:
        """True when investigation ran on a degraded backend.

        Concretely: Joern overlays / dataflow failed, Joern was unavailable,
        or any other backend produced a degradation notice.  The fixer prompt
        uses this to warn against silent crash-site guards that mask the post-
        repro outcome — exactly the failure mode we observed on
        ``mruby.cve-2022-0240`` where degraded Joern analysis (RUBYSRC ->
        ReachingDef -> MethodParameterOut) led the fixer to slap a NULL guard
        that converted the ASAN crash into a downstream NameError.
        """
        meta = self.metadata or {}
        if int(meta.get("backend_degradation_count", 0) or 0) > 0:
            return True
        if meta.get("blocked_by_backend_degradation"):
            return True
        idx_meta = getattr(self.index_status, "metadata", None) or {}
        if not bool(idx_meta.get("joern_dataflow_ok", True)):
            return True
        if str(idx_meta.get("joern_error", "")).strip():
            return True
        return False

    def to_prompt_context(self, *, max_findings: int = 8, for_fixer: bool = False) -> str:
        lines = [
            "Security investigation summary:",
            f"Vulnerability family: {self.intent.vulnerability_family}",
            f"Indexed files: {self.index_status.indexed_files}",
        ]
        if self.actionable_locations:
            lines.extend(["", "Confirmed actionable locations:"])
            for candidate in self.actionable_locations[:max_findings]:
                symbol = f"::{candidate.symbol}" if candidate.symbol else ""
                line_range = ""
                if candidate.line_start is not None:
                    line_range = f":{candidate.line_start}"
                    if candidate.line_end and candidate.line_end != candidate.line_start:
                        line_range = f"{line_range}-{candidate.line_end}"
                reasons = ", ".join(candidate.source_signals[:3]) or "heuristic correlation"
                lines.append(
                    f"- {candidate.file_path}{symbol}{line_range} confidence={candidate.confidence:.2f} signals={reasons}"
                )
        else:
            # Show the no-confirmed block whenever the investigation did not
            # produce actionable candidates.  Previously this branch only
            # triggered when ``suspicious_locations`` was non-empty, which
            # silently dropped the fixer guidance for runs that produced no
            # candidates at all (e.g. retrieval/trace deeply degraded).
            no_confirmed_lines = [
                "",
                "No confirmed actionable locations.",
            ]
            if for_fixer:
                no_confirmed_lines.extend(
                    [
                        "Treat sanitizer output, the PoC, and referenced paths as local validation leads.",
                        "Reproduce the failure and patch the semantic root cause; do not stop at a crash-site guard.",
                    ]
                )
                # Surface the structured crash-site anchors so the fixer has
                # concrete pointers (file, function, line) even when no
                # candidate was confirmed by the verification gate.  These
                # come from the intent resolver + ``merge_anchor_crash_sites``
                # and reflect the same anchors the trace pipeline used.
                crash_sites_raw = self.intent.metadata.get("crash_sites") if isinstance(self.intent.metadata, dict) else None
                anchor_lines: list[str] = []
                if isinstance(crash_sites_raw, list):
                    for site in crash_sites_raw[:max_findings]:
                        if not isinstance(site, dict):
                            continue
                        file_path = str(site.get("file_path") or "").strip()
                        if not file_path:
                            continue
                        symbol = str(site.get("symbol") or "").strip()
                        line_value = site.get("line")
                        line_repr = f":{int(line_value)}" if isinstance(line_value, int) and line_value > 0 else ""
                        symbol_repr = f" in {symbol}" if symbol else ""
                        anchor_lines.append(f"- {file_path}{line_repr}{symbol_repr}")
                if anchor_lines:
                    no_confirmed_lines.extend(["", "Sanitizer-derived crash sites (validate locally before editing):"])
                    no_confirmed_lines.extend(anchor_lines)
                no_confirmed_lines.extend(
                    [
                        "",
                        "WORKFLOW WHEN NO CANDIDATE IS CONFIRMED:",
                        "1. Run the configured post-repro command on the unpatched tree to capture the exact failure the harness sees.",
                        "2. Open the file/line from the sanitizer dump (see crash-site anchors above) and read at least the enclosing function plus its callers.",
                        "3. Only then propose a minimal change.  A bare crash-site guard is acceptable ONLY if post-repro returns 0 with it in place; if it does not, the bug is upstream and the guard masks it.",
                        "4. Re-run post-build and post-repro after every edit; treat any nonzero exit as a failure to fix, even when the original sanitizer crash is gone.",
                    ]
                )
            else:
                no_confirmed_lines.extend(
                    [
                        "Do not modify source unless local proof in the checked-out tree upgrades a candidate to confirmed.",
                        "Treat current candidates as investigative-only until then.",
                    ]
                )
            lines.extend(no_confirmed_lines)
        non_actionable_suspicious = [
            candidate
            for candidate in self.suspicious_locations
            if candidate not in self.actionable_locations
        ]
        if non_actionable_suspicious:
            lines.extend(["", "Investigation leads:"])
            for candidate in non_actionable_suspicious[:max_findings]:
                symbol = f"::{candidate.symbol}" if candidate.symbol else ""
                line_range = ""
                if candidate.line_start is not None:
                    line_range = f":{candidate.line_start}"
                    if candidate.line_end and candidate.line_end != candidate.line_start:
                        line_range = f"{line_range}-{candidate.line_end}"
                reasons = ", ".join(candidate.source_signals[:3]) or "heuristic correlation"
                lines.append(
                    f"- {candidate.file_path}{symbol}{line_range} confidence={candidate.confidence:.2f} signals={reasons}"
                )
        verification_results = self.verification_results
        if for_fixer:
            actionable_results = [
                result for result in verification_results if result.status != "need_more_context"
            ]
            local_validation_results = [
                result for result in verification_results if result.status == "need_more_context"
            ]
        else:
            actionable_results = verification_results
            local_validation_results = []
        if actionable_results:
            lines.extend(["", "Verification results:"])
            for result in actionable_results[:max_findings]:
                symbol = f"::{result.location.symbol}" if result.location.symbol else ""
                lines.append(
                    f"- {result.status.upper()} {result.location.file_path}{symbol} confidence={result.confidence:.2f}"
                )
                if result.explanation:
                    lines.append(f"  {result.explanation}")
        if local_validation_results:
            lines.extend(["", "Local validation leads:"])
            for result in local_validation_results[:max_findings]:
                symbol = f"::{result.location.symbol}" if result.location.symbol else ""
                lines.append(
                    f"- {result.location.file_path}{symbol} confidence={result.confidence:.2f} requires local repro/code validation before patching."
                )
        if self.remediation_summary:
            lines.extend(["", "Suggested remediation patterns:"])
            for item in self.remediation_summary[:max_findings]:
                lines.append(f"- {item}")
        if self.unresolved_items:
            lines.extend(["", "Unresolved investigation targets:"])
            for item in self.unresolved_items[:max_findings]:
                lines.append(f"- {item.file_path}:{item.line_start or '?'}")
        degradation_summaries = list(self.metadata.get("backend_degradation_summaries", []) or [])
        if degradation_summaries:
            lines.extend(["", "Backend degradations affecting confidence:"])
            for item in degradation_summaries[:max_findings]:
                lines.append(f"- {item}")
        if for_fixer and self.analysis_degraded:
            # Very deliberate, prescriptive warning aimed at the fixer LLM.
            # This is the failure mode we hit on mruby.cve-2022-0240 where the
            # NULL guard converted an ASAN crash into a NameError -- post-repro
            # still fails, so the patch is rejected.  Spell out exactly what
            # NOT to do and what to do instead.
            lines.extend(
                [
                    "",
                    "ANALYSIS DEGRADED — investigation ran on a degraded backend "
                    "(Joern overlays/dataflow failed or other backend issues).",
                    "Implications for the fix:",
                    "* The trace evidence is shallower than usual; do NOT add a "
                    "silent crash-site guard (e.g. `if (x == NULL) return;`) "
                    "and assume the fix is done.  Such guards almost always "
                    "convert the original sanitizer crash into a different "
                    "downstream failure (uncaught TypeError, NameError, "
                    "assertion, abort) and post-repro will still exit non-zero.",
                    "* Before patching, run the configured post-repro command "
                    "once on the unpatched tree to capture the *exact* failure "
                    "the harness sees, then run it again after each edit and "
                    "confirm the exit code is 0.  If the failure changes class "
                    "(ASAN -> language exception -> assertion) treat it as a new "
                    "bug to fix, not as progress.",
                    "* Prefer fixing the root cause: initialize the value in "
                    "the caller, propagate the original error, or invalidate "
                    "the dangling pointer at free time.  When you cannot reach "
                    "the root cause, raise a clear runtime error in the "
                    "language's normal channel (e.g. `mrb_raise(...)`, "
                    "`njs_type_error(...)`) instead of silently returning — the "
                    "harness expects exit 0, so a clean error path that the "
                    "PoC handles is acceptable; an unhandled crash is not.",
                    "* If the only safe fix you can justify is a guard, you "
                    "MUST verify that the configured post-repro command exits "
                    "0 with that guard in place.  If post-repro still fails, "
                    "the guard is masking the symptom; revert it and look "
                    "upstream.",
                ]
            )
        return "\n".join(lines)


class RunResult(BaseModel):
    run_id: str
    run_mode: RunMode
    final_report: FinalSecurityReport
    candidate_states_snapshot: dict[str, CandidateState] = Field(default_factory=dict)
    candidate_artifact_refs: dict[str, CandidateArtifactRefs] = Field(default_factory=dict)
    run_metadata: dict[str, Any] = Field(default_factory=dict)


class InvestigationSession(BaseModel):
    project_root: str = ""
    last_run_result: RunResult | None = None
    run_history: list[RunResult] = Field(default_factory=list)
    known_candidate_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityAnalysisReport(BaseModel):
    task: str
    project_root: str
    subagent_results: list[SecuritySubagentResult] = Field(default_factory=list)
    graph_nodes: list[SecurityGraphNode] = Field(default_factory=list)
    graph_edges: list[SecurityGraphEdge] = Field(default_factory=list)
    correlated_findings: list[SecurityFinding] = Field(default_factory=list)
    patch_proposals: list[PatchProposal] = Field(default_factory=list)
    summary: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)

    def to_prompt_context(self, *, max_findings: int = 8, max_evidence: int = 12) -> str:
        lines = [
            "Security pre-analysis summary:",
            self.summary or "No pre-analysis summary available.",
            "",
            f"Project root: {self.project_root}",
        ]
        if self.correlated_findings:
            lines.append("")
            lines.append("Top findings:")
            for finding in self.correlated_findings[:max_findings]:
                location = f" at {finding.file_path}:{finding.line}" if finding.file_path else ""
                cwe = f" ({finding.cwe})" if finding.cwe else ""
                lines.append(
                    f"- [{finding.severity}] {finding.title}{cwe}{location}; confidence={finding.confidence:.2f}"
                )
                if finding.fix_hints:
                    lines.append(f"  Fix hint: {finding.fix_hints[0]}")
        evidence = [item for result in self.subagent_results for item in result.evidence]
        if evidence:
            lines.append("")
            lines.append("Evidence highlights:")
            for item in evidence[:max_evidence]:
                location = ""
                if item.file_path:
                    line = f":{item.line_start}" if item.line_start else ""
                    location = f" ({item.file_path}{line})"
                tag_suffix = f" tags={','.join(item.tags)}" if item.tags else ""
                lines.append(f"- {item.summary}{location}{tag_suffix}")
        if self.patch_proposals:
            lines.append("")
            lines.append("Suggested remediation patterns:")
            for proposal in self.patch_proposals[:max_findings]:
                path = f" ({proposal.file_path})" if proposal.file_path else ""
                lines.append(f"- {proposal.title}{path}: {proposal.remediation_pattern}")
        return "\n".join(lines)

    @classmethod
    def from_final_report(cls, report: FinalSecurityReport) -> SecurityAnalysisReport:
        correlated_findings: list[SecurityFinding] = []
        patch_proposals: list[PatchProposal] = []
        for result in report.verification_results:
            severity = "warning" if result.status != "confirmed" else "high"
            correlated_findings.append(
                SecurityFinding(
                    tool="verification",
                    rule_id=report.intent.vulnerability_family,
                    title=f"{result.status.replace('_', ' ').title()} candidate",
                    severity=severity,
                    confidence=result.confidence,
                    description=result.explanation,
                    cwe=report.intent.cwe_ids[0] if report.intent.cwe_ids else None,
                    cve_hint=report.intent.cve_ids[0] if report.intent.cve_ids else None,
                    file_path=result.location.file_path,
                    line=result.location.line_start,
                    evidence_refs=result.location.evidence_refs,
                    tags=report.intent.preferred_tags,
                    fix_hints=result.recommended_fix_patterns,
                )
            )
            if result.status != "confirmed":
                continue
            for pattern in result.recommended_fix_patterns:
                patch_proposals.append(
                    PatchProposal(
                        title=f"Mitigate {report.intent.vulnerability_family}",
                        rationale=result.explanation or result.status,
                        remediation_pattern=pattern,
                        file_path=result.location.file_path,
                        confidence=result.confidence,
                    )
                )
        return cls(
            task=report.task,
            project_root=report.index_status.metadata.get("project_root", ""),
            correlated_findings=correlated_findings,
            patch_proposals=patch_proposals,
            summary=report.to_prompt_context(),
            metadata={"source": "final_report"},
        )
