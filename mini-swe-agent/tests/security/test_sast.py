import json

from minisweagent.security.sast import SecuritySASTRunner


def test_parse_sarif_normalizes_result(tmp_path):
    sarif_path = tmp_path / "report.sarif"
    sarif_path.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep"}},
                        "results": [
                            {
                                "ruleId": "python.lang.security.audit.subprocess-shell-true",
                                "level": "error",
                                "message": {"text": "Detected subprocess shell=True"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "app.py"},
                                            "region": {"startLine": 12},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    findings = SecuritySASTRunner().parse_sarif(sarif_path)

    assert len(findings) == 1
    assert findings[0].tool == "Semgrep"
    assert findings[0].file_path == "app.py"
    assert findings[0].line == 12
    assert "command_execution" in findings[0].tags


def test_sast_runner_with_explicit_empty_tool_list_runs_nothing(tmp_path):
    result = SecuritySASTRunner([]).run(tmp_path)

    assert result.finding_candidates == []
    assert result.metadata["tools"] == []
