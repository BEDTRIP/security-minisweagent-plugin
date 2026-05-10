"""Tool factory modules for each LLM-driven security agent.

Each submodule exposes a ``make_*_tools`` factory that returns a list of
``ToolDef`` tuples (schema, handler) ready to pass to ``run_agent_loop``.
"""
