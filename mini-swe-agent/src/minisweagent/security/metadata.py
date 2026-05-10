"""Heuristics for security tags and code risk labeling."""

from __future__ import annotations

import re
from pathlib import Path

from minisweagent.security.models import SecurityChunkTag

_TAG_PATTERNS: dict[SecurityChunkTag, tuple[str, ...]] = {
    SecurityChunkTag.INPUT_BOUNDARY: (
        r"\brequest\b",
        r"\binput\b",
        r"\bargv\b",
        r"\bquery_params?\b",
        r"\bform\b",
        r"\bjson\.loads\b",
        r"\bbody\b",
    ),
    SecurityChunkTag.AUTH: (
        r"\bauth\b",
        r"\bauthoriz",
        r"\bpermission\b",
        r"\brole\b",
        r"\btoken\b",
        r"\bsession\b",
    ),
    SecurityChunkTag.DESERIALIZATION: (
        r"\bpickle\.loads\b",
        r"\byaml\.load\b",
        r"\bmarshal\b",
        r"\bdeserialize\b",
    ),
    SecurityChunkTag.COMMAND_EXECUTION: (
        r"\bsubprocess\.",
        r"shell\s*=\s*true",
        r"\bos\.system\b",
        r"\bexec\(",
        r"\beval\(",
        r"\bpopen\(",
    ),
    SecurityChunkTag.SQL_CONSTRUCTION: (
        r"\bselect\b",
        r"\binsert\b",
        r"\bupdate\b",
        r"\bdelete\b",
        r"\bcursor\.execute\b",
        r"\braw\(",
    ),
    SecurityChunkTag.FILESYSTEM: (
        r"\bopen\(",
        r"\bwrite_text\b",
        r"\bread_text\b",
        r"\bunlink\b",
        r"\bmkdir\b",
    ),
    SecurityChunkTag.CRYPTO: (
        r"\bcrypt\b",
        r"\bhashlib\b",
        r"\bhmac\b",
        r"\bfernet\b",
        r"\bencrypt\b",
        r"\bdecrypt\b",
    ),
    SecurityChunkTag.SECRET: (
        r"api[_-]?key",
        r"secret",
        r"password",
        r"token",
        r"private[_-]?key",
    ),
    SecurityChunkTag.NETWORK: (
        r"\brequests\.",
        r"\bhttpx\.",
        r"\bsocket\b",
        r"\burlopen\b",
        r"\bconnect\b",
    ),
    SecurityChunkTag.DEPENDENCY: (
        r"\brequirements",
        r"\bpyproject",
        r"\bpackage\.json\b",
        r"\bimportlib\b",
        r"\bpip\b",
    ),
    SecurityChunkTag.SANITIZER: (
        r"\bsanitize",
        r"\bescape\b",
        r"\bquote\b",
        r"\bclean\b",
    ),
    SecurityChunkTag.VALIDATOR: (
        r"\bvalidate\b",
        r"\bschema\b",
        r"\bpydantic\b",
        r"\bassert\b",
    ),
    SecurityChunkTag.SOURCE: (
        r"\brequest\.",
        r"\binput\(",
        r"\bgetenv\b",
        r"\bstdin\b",
    ),
    SecurityChunkTag.SINK: (
        r"\bexecute\(",
        r"\bsend\(",
        r"\bwrite\(",
        r"\brun\(",
        r"\bloads\(",
    ),
    SecurityChunkTag.CROSS_BOUNDARY: (
        r"\bserialize\b",
        r"\bdeserialize\b",
        r"\bmarshal\b",
        r"\bproxy\b",
        r"\bforward\b",
    ),
}

_PATH_TAGS: dict[SecurityChunkTag, tuple[str, ...]] = {
    SecurityChunkTag.AUTH: ("auth", "permission", "session", "token"),
    SecurityChunkTag.NETWORK: ("api", "http", "client", "server", "socket"),
    SecurityChunkTag.SECRET: (".env", "secret", "credential", "vault", "key"),
    SecurityChunkTag.DEPENDENCY: ("requirements", "pyproject.toml", "poetry.lock", "package.json"),
    SecurityChunkTag.CRYPTO: ("crypto", "cipher", "hash", "sign"),
}


def detect_security_tags(content: str, file_path: str = "") -> list[str]:
    """Return heuristic security tags for a code chunk."""
    haystack = content.lower()
    path_text = file_path.lower()
    tags: set[str] = set()
    for tag, patterns in _TAG_PATTERNS.items():
        if any(re.search(pattern, haystack, re.IGNORECASE) for pattern in patterns):
            tags.add(tag.value)
    for tag, path_markers in _PATH_TAGS.items():
        if any(marker in path_text for marker in path_markers):
            tags.add(tag.value)
    if "sanitize" in haystack or "escape" in haystack:
        tags.add(SecurityChunkTag.SANITIZER.value)
    if "validate" in haystack or "validator" in haystack:
        tags.add(SecurityChunkTag.VALIDATOR.value)
    return sorted(tags)


def score_security_relevance(content: str, file_path: str = "") -> float:
    """Compute a lightweight score based on detected security tags."""
    tags = detect_security_tags(content, file_path)
    score = float(len(tags))
    path = Path(file_path)
    if path.name in {"auth.py", "settings.py", "security.py"}:
        score += 1.5
    if path.suffix in {".env", ".pem", ".key"}:
        score += 2.0
    return score


def summarize_risk_tags(tags: list[str]) -> str:
    """Generate a short risk summary string."""
    if not tags:
        return "No obvious security markers detected."
    return "Detected security markers: " + ", ".join(sorted(tags))
