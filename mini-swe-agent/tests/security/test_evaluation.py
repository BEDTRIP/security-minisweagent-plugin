from minisweagent.security.evaluation import (
    SecurityEvaluationCase,
    SecurityEvaluationHarness,
)
from minisweagent.security.models import PatchProposal, SecurityAnalysisReport, SecurityFinding


def test_evaluation_harness_scores_report():
    report = SecurityAnalysisReport(
        task="test",
        project_root="/repo",
        correlated_findings=[
            SecurityFinding(
                tool="bandit",
                rule_id="B602",
                title="Shell injection risk",
                file_path="app.py",
            )
        ],
        patch_proposals=[
            PatchProposal(
                title="Avoid shell true",
                rationale="shell=True is dangerous",
                remediation_pattern="Avoid shell=True and pass arguments as a list.",
            )
        ],
    )
    case = SecurityEvaluationCase(
        name="shell-injection",
        expected_paths=["app.py"],
        expected_rule_ids=["B602"],
        expected_remediation_keywords=["shell=True", "arguments as a list"],
    )

    result = SecurityEvaluationHarness().evaluate_case(report, case)

    assert result.retrieval_recall == 1.0
    assert result.finding_precision == 1.0
    assert result.remediation_coverage == 1.0
