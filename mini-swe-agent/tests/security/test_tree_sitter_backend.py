from pathlib import Path

from minisweagent.security.backends.trace_backend import HeuristicTraceBackend
from minisweagent.security.backends.tree_sitter_backend import TreeSitterBackend


def test_tree_sitter_backend_recognizes_supported_extensions():
    backend = TreeSitterBackend()

    assert backend.supports_path(Path("sample.py"))
    assert backend.supports_path(Path("sample.c"))
    assert backend.supports_path(Path("sample.cpp"))
    assert backend.supports_path(Path("sample.cs"))
    assert backend.supports_path(Path("sample.go"))
    assert backend.supports_path(Path("sample.hs"))
    assert backend.supports_path(Path("sample.java"))
    assert backend.supports_path(Path("sample.js"))
    assert backend.supports_path(Path("sample.kt"))
    assert backend.supports_path(Path("sample.rs"))
    assert backend.supports_path(Path("sample.swift"))
    assert backend.supports_path(Path("sample.zig"))
    assert not backend.supports_path(Path("sample.txt"))


def test_tree_sitter_backend_reads_enclosing_python_context(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "\n".join(
            [
                "def helper():",
                "    return 1",
                "",
                "def render_profile(request, cursor):",
                "    username = request.args['name']",
                "    query = \"SELECT * FROM users WHERE name = '%s'\" % username",
                "    return cursor.execute(query)",
            ]
        ),
        encoding="utf-8",
    )

    backend = TreeSitterBackend()
    context = backend.get_enclosing_context(tmp_path, "app.py", line_start=5, line_end=6)

    assert context is not None
    assert context["language"] == "python"
    assert context["node_type"] == "function_definition"
    assert "def render_profile" in context["code"]
    assert "cursor.execute(query)" in context["code"]


def test_tree_sitter_backend_finds_python_definition(tmp_path):
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "\n".join(
            [
                "def helper():",
                "    return 1",
                "",
                "def render_profile(request, cursor):",
                "    username = request.args['name']",
                "    return cursor.execute(username)",
            ]
        ),
        encoding="utf-8",
    )

    backend = TreeSitterBackend()
    result = backend.find_definition(tmp_path, "render_profile")

    assert result is not None
    assert result["file"] == "app.py"
    assert result["node_type"] == "function_definition"
    assert "def render_profile" in result["code"]


def test_tree_sitter_backend_bounds_large_enclosing_context(tmp_path):
    body = [f"    value_{idx} = {idx}" for idx in range(220)]
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "\n".join(
            [
                "def huge_function():",
                *body,
                "    return value_219",
            ]
        ),
        encoding="utf-8",
    )

    backend = TreeSitterBackend()
    context = backend.get_enclosing_context(tmp_path, "app.py", line_start=150, line_end=150, preview_radius=5)

    assert context is not None
    assert context["truncated"] is True
    assert context["preview_line_start"] == 145
    assert context["preview_line_end"] == 155
    assert len(context["code"].splitlines()) <= 11
    assert "value_149" in context["code"]
    assert "value_10" not in context["code"]


def test_tree_sitter_backend_traces_condition_guards(tmp_path):
    c_file = tmp_path / "vm.c"
    c_file.write_text(
        "\n".join(
            [
                "void njs_vmcode_interpreter(next_t *next) {",
                "    if (next == NULL) {",
                "        return;",
                "    }",
                "    if (next->array != NULL) {",
                "        use(next->array);",
                "    }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    backend = TreeSitterBackend()
    guards = backend.trace_condition_guards(tmp_path, "vm.c", "next", line_start=5, line_end=6)

    assert guards
    assert any("if (next == NULL)" in guard["code"] for guard in guards)
    assert any("next->array" in guard["code"] for guard in guards)


def test_heuristic_trace_backend_searches_c_project_files(tmp_path):
    c_file = tmp_path / "vm.c"
    c_file.write_text(
        "\n".join(
            [
                "static int helper(void) {",
                "    return 0;",
                "}",
                "",
                "void njs_vmcode_interpreter(void) {",
                "    helper();",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    backend = HeuristicTraceBackend()
    results = backend.search_symbol_in_project(tmp_path, "njs_vmcode_interpreter")

    assert results
    assert results[0]["file"] == "vm.c"


def test_heuristic_trace_backend_reads_enclosing_c_context(tmp_path):
    c_file = tmp_path / "vm.c"
    c_file.write_text(
        "\n".join(
            [
                "static int helper(void) {",
                "    return 0;",
                "}",
                "",
                "void njs_vmcode_interpreter(void) {",
                "    helper();",
                "    helper();",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    backend = HeuristicTraceBackend()
    snippet = backend.read_file_window(tmp_path, "vm.c", 6, 6, radius=0)

    assert "helper();" in snippet
    assert snippet.strip() == "helper();"


def test_heuristic_trace_backend_bounds_tree_sitter_window_to_radius(tmp_path):
    c_file = tmp_path / "vm.c"
    c_file.write_text(
        "\n".join(
            [
                "void njs_vmcode_interpreter(void) {",
                *[f"    helper_{idx}();" for idx in range(80)],
                "}",
            ]
        ),
        encoding="utf-8",
    )

    backend = HeuristicTraceBackend()
    snippet = backend.read_file_window(tmp_path, "vm.c", 40, 40, radius=2)

    assert "helper_36();" in snippet
    assert "helper_38();" in snippet
    assert "helper_35();" not in snippet
    assert "helper_75();" not in snippet
    assert len(snippet.splitlines()) <= 5
