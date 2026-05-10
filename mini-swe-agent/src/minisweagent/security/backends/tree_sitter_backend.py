"""Tree-sitter helpers for multi-language structural code inspection.

This backend is intentionally lightweight: it loads official Python grammar
packages when available and exposes a few generic operations that are useful
for trace/retrieval heuristics across many languages.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache, lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any

_MAX_CONTEXT_PREVIEW_LINES = 120
_MAX_CONTEXT_PREVIEW_CHARS = 6000


@dataclass(frozen=True)
class TreeSitterLanguageSpec:
    name: str
    module_name: str
    extensions: tuple[str, ...]
    container_node_types: frozenset[str]


_LANGUAGE_SPECS: tuple[TreeSitterLanguageSpec, ...] = (
    TreeSitterLanguageSpec(
        name="c",
        module_name="tree_sitter_c",
        extensions=(".c", ".h"),
        container_node_types=frozenset(
            {"function_definition", "declaration", "struct_specifier", "enum_specifier", "type_definition"}
        ),
    ),
    TreeSitterLanguageSpec(
        name="cpp",
        module_name="tree_sitter_cpp",
        extensions=(".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"),
        container_node_types=frozenset(
            {
                "function_definition",
                "declaration",
                "class_specifier",
                "struct_specifier",
                "namespace_definition",
                "template_declaration",
            }
        ),
    ),
    TreeSitterLanguageSpec(
        name="c_sharp",
        module_name="tree_sitter_c_sharp",
        extensions=(".cs",),
        container_node_types=frozenset(
            {
                "class_declaration",
                "struct_declaration",
                "interface_declaration",
                "enum_declaration",
                "method_declaration",
                "constructor_declaration",
            }
        ),
    ),
    TreeSitterLanguageSpec(
        name="go",
        module_name="tree_sitter_go",
        extensions=(".go",),
        container_node_types=frozenset({"function_declaration", "method_declaration", "type_declaration"}),
    ),
    TreeSitterLanguageSpec(
        name="haskell",
        module_name="tree_sitter_haskell",
        extensions=(".hs",),
        container_node_types=frozenset(
            {"function", "bind", "signature", "data_type", "type_synonym", "class", "instance"}
        ),
    ),
    TreeSitterLanguageSpec(
        name="java",
        module_name="tree_sitter_java",
        extensions=(".java",),
        container_node_types=frozenset(
            {
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
                "method_declaration",
                "constructor_declaration",
            }
        ),
    ),
    TreeSitterLanguageSpec(
        name="javascript",
        module_name="tree_sitter_javascript",
        extensions=(".js", ".jsx", ".mjs", ".cjs"),
        container_node_types=frozenset(
            {
                "function_declaration",
                "method_definition",
                "class_declaration",
                "generator_function_declaration",
                "arrow_function",
            }
        ),
    ),
    TreeSitterLanguageSpec(
        name="kotlin",
        module_name="tree_sitter_kotlin",
        extensions=(".kt", ".kts"),
        container_node_types=frozenset(
            {"class_declaration", "function_declaration", "object_declaration", "property_declaration"}
        ),
    ),
    TreeSitterLanguageSpec(
        name="python",
        module_name="tree_sitter_python",
        extensions=(".py",),
        container_node_types=frozenset({"function_definition", "class_definition"}),
    ),
    TreeSitterLanguageSpec(
        name="rust",
        module_name="tree_sitter_rust",
        extensions=(".rs",),
        container_node_types=frozenset(
            {"function_item", "struct_item", "enum_item", "trait_item", "impl_item", "mod_item"}
        ),
    ),
    TreeSitterLanguageSpec(
        name="swift",
        module_name="tree_sitter_swift",
        extensions=(".swift",),
        container_node_types=frozenset(
            {
                "class_declaration",
                "struct_declaration",
                "protocol_declaration",
                "enum_declaration",
                "function_declaration",
                "extension_declaration",
            }
        ),
    ),
    TreeSitterLanguageSpec(
        name="zig",
        module_name="tree_sitter_zig",
        extensions=(".zig",),
        container_node_types=frozenset({"fn_decl", "test_decl", "variable_declaration", "container_declaration"}),
    ),
)


class TreeSitterBackend:
    """Small wrapper around official Tree-sitter Python language wheels."""

    def __init__(self) -> None:
        self._specs_by_extension = {
            extension: spec for spec in _LANGUAGE_SPECS for extension in spec.extensions
        }
        self._parser_cache: dict[str, Any] = {}

    def is_available(self) -> bool:
        return _load_tree_sitter_core() is not None

    def get_spec_for_path(self, path: Path) -> TreeSitterLanguageSpec | None:
        return self._specs_by_extension.get(path.suffix.lower())

    def supports_path(self, path: Path) -> bool:
        return self.get_spec_for_path(path) is not None

    def iter_supported_files(self, project_root: Path) -> list[Path]:
        files: list[Path] = []
        for path in project_root.rglob("*"):
            if not path.is_file():
                continue
            if any(part.startswith(".") for part in path.parts):
                continue
            if self.supports_path(path):
                files.append(path)
        return files

    def get_enclosing_context(
        self,
        project_root: Path,
        file_path: str,
        *,
        line_start: int | None,
        line_end: int | None,
        preview_radius: int | None = None,
    ) -> dict[str, Any] | None:
        path = project_root / file_path
        spec = self.get_spec_for_path(path)
        if spec is None:
            return None
        parser = self._parser_for_spec(spec)
        if parser is None:
            return None
        content = path.read_text(encoding="utf-8", errors="replace")
        if not content:
            return None
        line_index = max((line_start or line_end or 1) - 1, 0)
        tree = parser.parse(content.encode("utf-8"))
        node = self._smallest_enclosing_container(tree.root_node, spec, line_index)
        if node is None:
            return None
        lines = content.splitlines()
        start_line = node.start_point[0] + 1
        end_line = node.end_point[0] + 1
        preview = _bounded_code_preview(
            lines,
            start_line=start_line,
            end_line=end_line,
            anchor_line=line_start or line_end or start_line,
            preview_radius=preview_radius,
        )
        return {
            "language": spec.name,
            "node_type": node.type,
            "line_start": start_line,
            "line_end": end_line,
            "code": preview["code"],
            "preview_line_start": preview["preview_line_start"],
            "preview_line_end": preview["preview_line_end"],
            "truncated": preview["truncated"],
        }

    def find_definition(
        self,
        project_root: Path,
        symbol: str,
        *,
        file_hint: str = "",
    ) -> dict[str, Any] | None:
        """Find the first enclosing definition-like node mentioning a symbol."""
        paths = self._ordered_paths(project_root, file_hint=file_hint)
        pattern = re.compile(rf"\b{re.escape(symbol)}\b")
        for path in paths:
            parsed = self._parse_path(path)
            if parsed is None:
                continue
            spec, content, tree = parsed
            lines = content.splitlines()
            for node in self._iter_container_nodes(tree.root_node, spec):
                snippet = _node_text(content, node)
                if not pattern.search(snippet):
                    continue
                start_line = node.start_point[0] + 1
                end_line = node.end_point[0] + 1
                preview = _bounded_code_preview(
                    lines,
                    start_line=start_line,
                    end_line=end_line,
                    anchor_line=start_line,
                )
                return {
                    "language": spec.name,
                    "file": str(path.relative_to(project_root)),
                    "node_type": node.type,
                    "line_start": start_line,
                    "line_end": end_line,
                    "code": preview["code"],
                    "preview_line_start": preview["preview_line_start"],
                    "preview_line_end": preview["preview_line_end"],
                    "truncated": preview["truncated"],
                }
        return None

    def trace_condition_guards(
        self,
        project_root: Path,
        file_path: str,
        symbol: str,
        *,
        line_start: int | None = None,
        line_end: int | None = None,
        max_results: int = 8,
    ) -> list[dict[str, Any]]:
        """Locate nearby conditional guards mentioning a symbol."""
        path = project_root / file_path
        parsed = self._parse_path(path)
        if parsed is None:
            return []
        spec, content, tree = parsed
        anchor_line = max((line_start or line_end or 1) - 1, 0)
        scope = self._smallest_enclosing_container(tree.root_node, spec, anchor_line) or tree.root_node
        lines = content.splitlines()
        pattern = re.compile(rf"\b{re.escape(symbol)}\b")
        results: list[dict[str, Any]] = []
        for node in self._iter_guard_nodes(scope):
            snippet = _node_text(content, node)
            if not pattern.search(snippet):
                continue
            start_line_num = node.start_point[0] + 1
            end_line_num = node.end_point[0] + 1
            guard_code = "\n".join(lines[start_line_num - 1 : end_line_num])
            results.append(
                {
                    "language": spec.name,
                    "node_type": node.type,
                    "line_start": start_line_num,
                    "line_end": end_line_num,
                    "code": guard_code,
                }
            )
            if len(results) >= max_results:
                break
        return results

    def _parser_for_spec(self, spec: TreeSitterLanguageSpec) -> Any:
        parser = self._parser_cache.get(spec.name)
        if parser is not None:
            return parser
        core = _load_tree_sitter_core()
        if core is None:
            return None
        module = _load_language_module(spec.module_name)
        if module is None:
            return None
        language_factory = getattr(module, "language", None)
        if language_factory is None:
            return None
        language = core["Language"](language_factory())
        parser_cls = core["Parser"]
        try:
            parser = parser_cls(language)
        except TypeError:
            parser = parser_cls()
            parser.language = language
        self._parser_cache[spec.name] = parser
        return parser

    def _parse_path(self, path: Path) -> tuple[TreeSitterLanguageSpec, str, Any] | None:
        spec = self.get_spec_for_path(path)
        if spec is None:
            return None
        parser = self._parser_for_spec(spec)
        if parser is None:
            return None
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if not content:
            return None
        tree = parser.parse(content.encode("utf-8"))
        return spec, content, tree

    def _smallest_enclosing_container(self, node: Any, spec: TreeSitterLanguageSpec, line_index: int) -> Any | None:
        if not (node.start_point[0] <= line_index <= node.end_point[0]):
            return None
        best = None
        if node.type in spec.container_node_types:
            best = node
        for child in node.children:
            candidate = self._smallest_enclosing_container(child, spec, line_index)
            if candidate is None:
                continue
            if best is None or _node_span(candidate) <= _node_span(best):
                best = candidate
        return best

    def _ordered_paths(self, project_root: Path, *, file_hint: str = "") -> list[Path]:
        files = self.iter_supported_files(project_root)
        if not file_hint:
            return files
        return sorted(files, key=lambda path: 0 if str(path.relative_to(project_root)) == file_hint else 1)

    def _iter_container_nodes(self, node: Any, spec: TreeSitterLanguageSpec):
        if node.type in spec.container_node_types:
            yield node
        for child in node.children:
            yield from self._iter_container_nodes(child, spec)

    def _iter_guard_nodes(self, node: Any):
        if "if" in node.type or "guard" in node.type or "conditional" in node.type or "while" in node.type:
            yield node
        for child in node.children:
            yield from self._iter_guard_nodes(child)


def _node_span(node: Any) -> int:
    start = node.start_point[0], node.start_point[1]
    end = node.end_point[0], node.end_point[1]
    return (end[0] - start[0]) * 10_000 + (end[1] - start[1])


def _node_text(content: str, node: Any) -> str:
    lines = content.splitlines()
    start_line = node.start_point[0] + 1
    end_line = node.end_point[0] + 1
    return "\n".join(lines[start_line - 1 : end_line])


def _bounded_code_preview(
    lines: list[str],
    *,
    start_line: int,
    end_line: int,
    anchor_line: int,
    preview_radius: int | None = None,
    max_lines: int = _MAX_CONTEXT_PREVIEW_LINES,
    max_chars: int = _MAX_CONTEXT_PREVIEW_CHARS,
) -> dict[str, Any]:
    if not lines:
        return {
            "code": "",
            "preview_line_start": start_line,
            "preview_line_end": end_line,
            "truncated": False,
        }

    start_line = max(1, start_line)
    end_line = min(len(lines), max(start_line, end_line))
    anchor_line = min(max(anchor_line, start_line), end_line)
    if preview_radius is not None:
        preview_radius = max(preview_radius, 0)
        preview_start = max(start_line, anchor_line - preview_radius)
        preview_end = min(end_line, anchor_line + preview_radius)
    else:
        window_span = max(max_lines - 1, 0)
        half_window = window_span // 2
        preview_start = max(start_line, anchor_line - half_window)
        preview_end = min(end_line, preview_start + window_span)
        preview_start = max(start_line, preview_end - window_span)

    snippet = "\n".join(lines[preview_start - 1 : preview_end])
    truncated = preview_start > start_line or preview_end < end_line
    if len(snippet) > max_chars:
        snippet = _truncate_text(snippet, limit=max_chars)
        truncated = True
    return {
        "code": snippet,
        "preview_line_start": preview_start,
        "preview_line_end": preview_end,
        "truncated": truncated,
    }


def _truncate_text(text: str, *, limit: int) -> str:
    if len(text) <= limit:
        return text
    marker = "\n... [truncated]"
    if limit <= len(marker):
        return text[:limit]
    return text[: limit - len(marker)] + marker


@lru_cache(maxsize=1)
def _load_tree_sitter_core() -> dict[str, Any] | None:
    try:
        module = import_module("tree_sitter")
    except ImportError:
        return None
    return {"Language": getattr(module, "Language", None), "Parser": getattr(module, "Parser", None)}


@cache
def _load_language_module(module_name: str) -> Any | None:
    try:
        return import_module(module_name)
    except ImportError:
        return None
