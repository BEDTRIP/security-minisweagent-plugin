import asyncio
import sys
from types import SimpleNamespace
from unittest.mock import patch

from tenacity import AsyncRetrying, retry_if_not_exception_type, stop_after_attempt, wait_none

from minisweagent.security.llm_loop import make_finish_schema, run_agent_loop


def _response(*, content="", tool_calls=None):
    return SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content=content,
                    tool_calls=tool_calls or [],
                )
            )
        ]
    )


def _tool_call(name: str, arguments: str, *, tool_id: str = "tool-1"):
    return SimpleNamespace(
        id=tool_id,
        function=SimpleNamespace(name=name, arguments=arguments),
    )


async def _noop_tool(**kwargs):
    return kwargs


def test_run_agent_loop_retries_once_after_no_tool_calls():
    responses = [
        _response(content="I think the skeleton is enough."),
        _response(tool_calls=[_tool_call("_finish", '{"trace_status":"partial","trace_confidence":0.7,"summary":"used retry"}')]),
    ]

    async def fake_acompletion(**kwargs):
        return responses.pop(0)

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion)
    finish_schema = make_finish_schema(
        description="Finish",
        properties={
            "trace_status": {"type": "string"},
            "trace_confidence": {"type": "number"},
            "summary": {"type": "string"},
        },
        required=["trace_status", "trace_confidence", "summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
                no_tool_call_retry_limit=1,
                no_tool_call_fallback={"_no_tool_calls": True},
            )
        )

    assert result is not None
    assert result["trace_status"] == "partial"


def test_run_agent_loop_returns_fallback_after_repeated_no_tool_calls():
    responses = [
        _response(content="No tools."),
        _response(content="Still no tools."),
    ]

    async def fake_acompletion(**kwargs):
        return responses.pop(0)

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion)
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
                no_tool_call_retry_limit=1,
                no_tool_call_fallback={"_no_tool_calls": True},
            )
        )

    assert result == {"_no_tool_calls": True, "_loop_stop_reason": "no_tool_calls"}


def test_run_agent_loop_retries_transient_llm_errors_and_preserves_stop_reason_fallbacks():
    responses = [
        RuntimeError("temporary failure"),
        _response(tool_calls=[_tool_call("_finish", '{"summary":"recovered"}')]),
    ]

    async def fake_acompletion(**kwargs):
        response = responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    test_retry = AsyncRetrying(
        reraise=True,
        stop=stop_after_attempt(2),
        wait=wait_none(),
        retry=retry_if_not_exception_type((KeyboardInterrupt,)),
    )

    with (
        patch.dict(sys.modules, {"litellm": fake_litellm}),
        patch("minisweagent.security.llm_loop.async_retry", return_value=test_retry),
    ):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
                llm_error_fallback={"summary": "failed"},
            )
        )

    assert result == {"summary": "recovered"}


def test_run_agent_loop_returns_structured_error_fallback_after_llm_failure():
    async def fake_acompletion(**kwargs):
        raise RuntimeError("provider unavailable")

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    test_retry = AsyncRetrying(
        reraise=True,
        stop=stop_after_attempt(2),
        wait=wait_none(),
        retry=retry_if_not_exception_type((KeyboardInterrupt,)),
    )

    with (
        patch.dict(sys.modules, {"litellm": fake_litellm}),
        patch("minisweagent.security.llm_loop.async_retry", return_value=test_retry),
    ):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
                llm_error_fallback={"summary": "failed"},
            )
        )

    assert result["summary"] == "failed"
    assert result["_loop_stop_reason"] == "llm_error"
    assert "provider unavailable" in result["_loop_error"]


def test_run_agent_loop_normalizes_message_content_before_acompletion():
    captured_messages = []

    async def fake_acompletion(**kwargs):
        captured_messages.append(kwargs["messages"])
        return _response(tool_calls=[_tool_call("_finish", '{"summary":"ok"}')])

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt={"type": "text", "text": "system"},
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
            )
        )

    assert result == {"summary": "ok"}
    assert captured_messages[0][0]["content"] == '[{"type": "text", "text": "system"}]'


def test_run_agent_loop_stringifies_invalid_message_content_before_acompletion():
    captured_messages = []

    async def fake_acompletion(**kwargs):
        captured_messages.append(kwargs["messages"])
        return _response(tool_calls=[_tool_call("_finish", '{"summary":"ok"}')])

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt={"unexpected": "object"},
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
            )
        )

    assert result == {"summary": "ok"}
    assert captured_messages[0][0]["content"] == '{"unexpected": "object"}'


def test_run_agent_loop_tolerates_invalid_assistant_content_shape():
    async def fake_acompletion(**kwargs):
        return _response(
            content={"unexpected": "object"},
            tool_calls=[_tool_call("_finish", '{"summary":"ok"}')],
        )

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
            )
        )

    assert result == {"summary": "ok"}


def test_run_agent_loop_sends_empty_content_for_tool_call_assistant_messages():
    captured_messages = []
    responses = [
        _response(tool_calls=[_tool_call("_noop_tool", '{"value":"x"}')]),
        _response(tool_calls=[_tool_call("_finish", '{"summary":"ok"}')]),
    ]

    async def fake_acompletion(**kwargs):
        captured_messages.append(kwargs["messages"])
        return responses.pop(0)

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )
    noop_schema = {
        "type": "function",
        "function": {
            "name": "_noop_tool",
            "description": "No-op tool",
            "parameters": {
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "required": ["value"],
            },
        },
    }

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(noop_schema, _noop_tool), (finish_schema, _noop_tool)],
                initial_message="user",
            )
        )

    assert result == {"summary": "ok"}
    assert captured_messages[1][2]["role"] == "assistant"
    assert captured_messages[1][2]["content"] == ""
    assert captured_messages[1][2]["tool_calls"][0]["function"]["name"] == "_noop_tool"


def test_run_agent_loop_skips_empty_assistant_messages_without_content_or_tool_calls():
    captured_messages = []
    responses = [
        _response(content=None, tool_calls=[]),
        _response(tool_calls=[_tool_call("_finish", '{"summary":"ok"}')]),
    ]

    async def fake_acompletion(**kwargs):
        captured_messages.append(kwargs["messages"])
        return responses.pop(0)

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
                no_tool_call_retry_limit=1,
                no_tool_call_fallback={"summary": "fallback"},
            )
        )

    assert result == {"summary": "ok"}
    assert len(captured_messages[1]) == 3
    assert [msg["role"] for msg in captured_messages[1]] == ["system", "user", "user"]


def test_run_agent_loop_returns_fallback_for_missing_choices():
    async def fake_acompletion(**kwargs):
        return SimpleNamespace(choices=[])

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
                llm_error_fallback={"summary": "failed"},
            )
        )

    assert result["summary"] == "failed"
    assert result["_loop_stop_reason"] == "malformed_response"
    assert "missing choices" in result["_loop_error"]


def test_run_agent_loop_returns_fallback_for_invalid_finish_arguments():
    async def fake_acompletion(**kwargs):
        return _response(tool_calls=[_tool_call("_finish", '{"summary":')])

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(finish_schema, _noop_tool)],
                initial_message="user",
                llm_error_fallback={"summary": "failed"},
            )
        )

    assert result["summary"] == "failed"
    assert result["_loop_stop_reason"] == "malformed_response"
    assert "invalid json arguments" in result["_loop_error"].lower()


def test_run_agent_loop_returns_max_steps_fallback():
    responses = [_response(tool_calls=[_tool_call("_noop_tool", '{"value":"x"}')]) for _ in range(2)]

    async def fake_acompletion(**kwargs):
        return responses.pop(0)

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )
    noop_schema = {
        "type": "function",
        "function": {
            "name": "_noop_tool",
            "description": "No-op tool",
            "parameters": {
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "required": ["value"],
            },
        },
    }

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(noop_schema, _noop_tool), (finish_schema, _noop_tool)],
                initial_message="user",
                max_steps=1,
                max_steps_fallback={"summary": "maxed"},
            )
        )

    assert result == {"summary": "maxed", "_loop_stop_reason": "max_steps_exceeded"}


def test_run_agent_loop_compacts_oversized_tool_output_before_history_append():
    captured_messages = []
    long_payload = "x" * 20_000
    responses = [
        _response(tool_calls=[_tool_call("_noop_tool", '{"value":"x"}')]),
        _response(tool_calls=[_tool_call("_finish", '{"summary":"ok"}')]),
    ]

    async def fake_acompletion(**kwargs):
        captured_messages.append(kwargs["messages"])
        return responses.pop(0)

    async def long_tool(**kwargs):
        return long_payload

    fake_litellm = SimpleNamespace(acompletion=fake_acompletion, exceptions=SimpleNamespace())
    finish_schema = make_finish_schema(
        description="Finish",
        properties={"summary": {"type": "string"}},
        required=["summary"],
    )
    noop_schema = {
        "type": "function",
        "function": {
            "name": "_noop_tool",
            "description": "No-op tool",
            "parameters": {
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "required": ["value"],
            },
        },
    }

    with patch.dict(sys.modules, {"litellm": fake_litellm}):
        result = asyncio.run(
            run_agent_loop(
                system_prompt="system",
                tools=[(noop_schema, long_tool), (finish_schema, _noop_tool)],
                initial_message="user",
            )
        )

    assert result == {"summary": "ok"}
    tool_message = captured_messages[1][-1]
    assert tool_message["role"] == "tool"
    assert len(tool_message["content"]) <= 12_100
    assert '[tool output compacted: tool="_noop_tool"' in tool_message["content"]
    assert "... [tool output truncated]" in tool_message["content"]
