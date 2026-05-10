"""Minimal evaluation harness for the security agent MVP."""

from __future__ import annotations

from pydantic import BaseModel, Field

from minisweagent.security.models import SecurityAnalysisReport


class SecurityEvaluationCase(BaseModel):
    name: str
    expected_paths: list[str] = Field(default_factory=list)
    expected_rule_ids: list[str] = Field(default_factory=list)
    expected_remediation_keywords: list[str] = Field(default_factory=list)


class SecurityEvaluationResult(BaseModel):
    case_name: str
    retrieval_recall: float
    finding_precision: float
    remediation_coverage: float


class SecurityEvaluationHarness:
    """Score reports against lightweight expectations."""

    def evaluate_case(
        self,
        report: SecurityAnalysisReport,
        case: SecurityEvaluationCase,
    ) -> SecurityEvaluationResult:
        found_paths = {finding.file_path for finding in report.correlated_findings if finding.file_path}
        path_hits = len(found_paths.intersection(case.expected_paths))
        retrieval_recall = path_hits / len(case.expected_paths) if case.expected_paths else 1.0

        found_rule_ids = {finding.rule_id for finding in report.correlated_findings}
        precision_hits = len(found_rule_ids.intersection(case.expected_rule_ids))
        finding_precision = precision_hits / len(report.correlated_findings) if report.correlated_findings else 0.0

        remediation_text = " ".join(
            proposal.remediation_pattern for proposal in report.patch_proposals
        ).lower()
        remediation_hits = sum(
            1 for keyword in case.expected_remediation_keywords if keyword.lower() in remediation_text
        )
        remediation_coverage = (
            remediation_hits / len(case.expected_remediation_keywords)
            if case.expected_remediation_keywords
            else 1.0
        )

        return SecurityEvaluationResult(
            case_name=case.name,
            retrieval_recall=retrieval_recall,
            finding_precision=finding_precision,
            remediation_coverage=remediation_coverage,
        )
