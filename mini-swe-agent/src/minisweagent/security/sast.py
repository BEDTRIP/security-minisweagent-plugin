"""SAST integrations and result normalization for the security agent."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from minisweagent.security.metadata import detect_security_tags
from minisweagent.security.models import SecurityEvidence, SecurityFinding, SecuritySubagentResult


class SecuritySASTRunner:
    """Run a small baseline of SAST tools with graceful degradation."""

    def __init__(self, tools: list[str] | None = None):
        self.tools = ["bandit", "pip-audit", "safety"] if tools is None else tools

    def run(self, project_root: Path) -> SecuritySubagentResult:
        findings: list[SecurityFinding] = []
        evidence: list[SecurityEvidence] = []
        messages: list[str] = []
        for tool in self.tools:
            if tool == "bandit":
                tool_findings, tool_messages = self._run_bandit(project_root)
            elif tool == "semgrep":
                tool_findings, tool_messages = self._run_semgrep(project_root)
            elif tool == "pip-audit":
                tool_findings, tool_messages = self._run_pip_audit(project_root)
            elif tool == "safety":
                tool_findings, tool_messages = self._run_safety(project_root)
            else:
                tool_findings, tool_messages = [], [f"Unsupported SAST tool skipped: {tool}"]
            findings.extend(tool_findings)
            messages.extend(tool_messages)
        for finding in findings:
            evidence.append(
                SecurityEvidence(
                    source="sast",
                    kind="finding",
                    summary=f"{finding.title}: {finding.description or finding.rule_id}",
                    file_path=finding.file_path,
                    line_start=finding.line,
                    line_end=finding.line,
                    score=finding.confidence,
                    tags=finding.tags,
                    metadata={"tool": finding.tool, "rule_id": finding.rule_id},
                )
            )
        summary = "; ".join(messages) if messages else "No SAST findings."
        return SecuritySubagentResult(
            subagent="sast",
            summary=summary,
            evidence=evidence,
            finding_candidates=findings,
            confidence=min(1.0, 0.3 + 0.1 * len(findings)),
            source_refs=sorted({finding.tool for finding in findings}),
            metadata={"tools": self.tools},
        )

    def parse_sarif(self, sarif_path: Path) -> list[SecurityFinding]:
        """Ingest SARIF results into the internal finding schema."""
        data = json.loads(sarif_path.read_text(encoding="utf-8"))
        findings: list[SecurityFinding] = []
        for run in data.get("runs", []):
            tool_name = run.get("tool", {}).get("driver", {}).get("name", "sarif")
            for result in run.get("results", []):
                locations = result.get("locations", [])
                file_path = ""
                line = None
                if locations:
                    region = locations[0].get("physicalLocation", {}).get("region", {})
                    artifact = locations[0].get("physicalLocation", {}).get("artifactLocation", {})
                    file_path = artifact.get("uri", "")
                    line = region.get("startLine")
                message = result.get("message", {}).get("text", "")
                finding = SecurityFinding(
                    tool=tool_name,
                    rule_id=result.get("ruleId", "sarif-finding"),
                    title=result.get("ruleId", "sarif-finding"),
                    severity=result.get("level", "warning"),
                    confidence=0.7,
                    description=message,
                    file_path=file_path,
                    line=line,
                    tags=detect_security_tags(message, file_path),
                    metadata={"fingerprints": result.get("fingerprints", {})},
                )
                findings.append(finding)
        return findings

    def _run_bandit(self, project_root: Path) -> tuple[list[SecurityFinding], list[str]]:
        if not _is_tool_available("bandit"):
            return [], ["Bandit not installed"]
        command = [sys.executable, "-m", "bandit", "-r", str(project_root), "-f", "json"]
        payload, messages = _run_json_command(command, cwd=project_root)
        results = payload.get("results", []) if payload else []
        findings = [
            SecurityFinding(
                tool="bandit",
                rule_id=item.get("test_id", "bandit"),
                title=item.get("test_name", "Bandit finding"),
                severity=item.get("issue_severity", "warning").lower(),
                confidence=_confidence_from_text(item.get("issue_confidence", "medium")),
                description=item.get("issue_text", ""),
                cwe=_extract_cwe(item),
                file_path=_relative_path(project_root, item.get("filename", "")),
                line=item.get("line_number"),
                tags=detect_security_tags(item.get("code", ""), item.get("filename", "")),
                fix_hints=[item.get("more_info", "")] if item.get("more_info") else [],
                metadata={"code": item.get("code", ""), "more_info": item.get("more_info", "")},
            )
            for item in results
        ]
        return findings, messages or [f"Bandit returned {len(findings)} finding(s)"]

    def _run_semgrep(self, project_root: Path) -> tuple[list[SecurityFinding], list[str]]:
        if not _is_tool_available("semgrep"):
            return [], ["Semgrep not installed"]
        command = ["semgrep", "scan", "--json", "--quiet", "--config", "auto", str(project_root)]
        payload, messages = _run_json_command(command, cwd=project_root)
        findings: list[SecurityFinding] = []
        for item in payload.get("results", []) if isinstance(payload, dict) else []:
            start = item.get("start", {})
            path = item.get("path", "")
            extra = item.get("extra", {})
            severity = str(extra.get("severity", "warning")).lower()
            message = extra.get("message", "")
            metadata = {
                "metavars": extra.get("metavars", {}),
                "engine_kind": extra.get("engine_kind", ""),
                "fix": extra.get("fix", ""),
            }
            findings.append(
                SecurityFinding(
                    tool="semgrep",
                    rule_id=item.get("check_id", "semgrep"),
                    title=item.get("check_id", "Semgrep finding"),
                    severity=severity,
                    confidence=0.75,
                    description=message,
                    file_path=_relative_path(project_root, path),
                    line=start.get("line"),
                    tags=detect_security_tags(message or extra.get("lines", ""), path),
                    fix_hints=[extra.get("fix", "")] if extra.get("fix") else [],
                    metadata=metadata,
                )
            )
        return findings, messages or [f"Semgrep returned {len(findings)} finding(s)"]

    def _run_pip_audit(self, project_root: Path) -> tuple[list[SecurityFinding], list[str]]:
        if not _is_tool_available("pip-audit"):
            return [], ["pip-audit not installed"]
        command = [sys.executable, "-m", "pip_audit", "-f", "json"]
        payload, messages = _run_json_command(command, cwd=project_root)
        findings: list[SecurityFinding] = []
        for dep in payload.get("dependencies", []) if payload else []:
            for vuln in dep.get("vulns", []):
                fix_versions = vuln.get("fix_versions", [])
                findings.append(
                    SecurityFinding(
                        tool="pip-audit",
                        rule_id=vuln.get("id", "dependency-vuln"),
                        title=f"Dependency vulnerability in {dep.get('name', 'unknown')}",
                        severity="warning",
                        confidence=0.9,
                        description=vuln.get("description", ""),
                        cve_hint=vuln.get("id"),
                        file_path="requirements/dependencies",
                        tags=["dependency"],
                        fix_hints=[f"Upgrade to one of: {', '.join(fix_versions)}"] if fix_versions else [],
                        metadata={"package": dep.get("name"), "version": dep.get("version")},
                    )
                )
        return findings, messages or [f"pip-audit returned {len(findings)} finding(s)"]

    def _run_safety(self, project_root: Path) -> tuple[list[SecurityFinding], list[str]]:
        if not _is_tool_available("safety"):
            return [], ["Safety not installed"]
        command = [sys.executable, "-m", "safety", "check", "--json"]
        payload, messages = _run_json_command(command, cwd=project_root)
        findings: list[SecurityFinding] = []
        items = payload if isinstance(payload, list) else payload.get("vulnerabilities", []) if payload else []
        for item in items:
            vuln_id = item.get("id") or item.get("vulnerability_id") or "safety"
            package_name = item.get("package_name", "unknown")
            findings.append(
                SecurityFinding(
                    tool="safety",
                    rule_id=str(vuln_id),
                    title=f"Dependency vulnerability in {package_name}",
                    severity="warning",
                    confidence=0.85,
                    description=item.get("advisory", ""),
                    cve_hint=item.get("cve"),
                    file_path="requirements/dependencies",
                    tags=["dependency"],
                    metadata=item,
                )
            )
        return findings, messages or [f"Safety returned {len(findings)} finding(s)"]


def _run_json_command(command: list[str], *, cwd: Path) -> tuple[dict[str, Any] | list[Any], list[str]]:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        return {}, [f"Failed to run {' '.join(command)}: {exc}"]
    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()
    messages = [msg for msg in [stderr] if msg]
    if not stdout:
        return {}, messages
    try:
        return json.loads(stdout), messages
    except json.JSONDecodeError:
        return {}, messages + [f"Non-JSON output from {' '.join(command)}"]


def _is_tool_available(executable: str) -> bool:
    normalized = executable.replace("_", "-")
    return shutil.which(normalized) is not None or shutil.which(executable) is not None


def _extract_cwe(item: dict[str, Any]) -> str | None:
    cwe = item.get("issue_cwe")
    if isinstance(cwe, dict):
        cwe_id = cwe.get("id")
        return f"CWE-{cwe_id}" if cwe_id else None
    return None


def _confidence_from_text(value: str) -> float:
    mapping = {"low": 0.45, "medium": 0.65, "high": 0.85}
    return mapping.get(value.lower(), 0.5)


def _relative_path(project_root: Path, file_path: str) -> str:
    try:
        return str(Path(file_path).resolve().relative_to(project_root.resolve()))
    except Exception:
        return file_path
