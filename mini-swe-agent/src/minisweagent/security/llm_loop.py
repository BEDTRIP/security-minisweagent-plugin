"""Shared LLM tool-calling loop for all security subagents.

Each security agent (Retrieval, Trace, Verification, Orchestrator, Session)
uses this loop to run an LLM reasoning cycle with tool access. The caller
provides tool definitions and handlers; this module manages the message
history and LLM interaction.

Usage pattern::

    gathered = []

    async def my_tool(query: str) -> str:
        result = do_something(query)
        gathered.append(result)
        return json.dumps(result)

    finish_args = await run_agent_loop(
        system_prompt=MY_PROMPT,
        tools=[(MY_TOOL_SCHEMA, my_tool), (FINISH_SCHEMA, _finish_sentinel)],
        initial_message="...",
        model_name="openai/gpt-5.4-nano",
        loop_name="my_subagent",
    )
    # finish_args is the dict passed to _finish, or None on timeout/error
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable
from typing import Any

from minisweagent.models.utils.openai_multimodal import normalize_chat_content
from minisweagent.models.utils.retry import async_retry

logger = logging.getLogger("security.llm_loop")

_DEFAULT_MODEL = os.getenv("MSWEA_SECURITY_MODEL", "anthropic/claude-haiku-4-5")
_MAX_TOOL_MESSAGE_CHARS = 12_000

# A tool definition is a 2-tuple: (OpenAI-format schema dict, async callable handler).
ToolDef = tuple[dict, Callable]


def _preview_for_log(obj: Any, *, limit: int = 420) -> str:
    """Compact one-line preview for log lines (UTF-8 safe, newlines flattened)."""
    try:
        text = obj if isinstance(obj, str) else json.dumps(obj, default=str, ensure_ascii=False)
    except TypeError:
        text = repr(obj)
    text = " ".join(text.split())
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def _build_stop_payload(
    reason: str,
    *,
    fallback: dict[str, Any] | None = None,
    error: str = "",
) -> dict[str, Any]:
    payload = dict(fallback or {})
    payload["_loop_stop_reason"] = reason
    if reason == "no_tool_calls":
        payload["_no_tool_calls"] = True
    if error:
        payload["_loop_error"] = error
    return payload


def _normalize_message_for_api(message: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(message)
    if "content" not in normalized:
        if normalized.get("tool_calls"):
            normalized["content"] = ""
        return normalized

    content = _safe_normalize_chat_content(normalized["content"])
    if content is None:
        normalized["content"] = ""
        return normalized

    normalized["content"] = content
    return normalized


def _prepare_messages_for_api(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    prepared = [_normalize_message_for_api(msg) for msg in messages]
    # Force plain builtins before handing off to LiteLLM.
    return json.loads(json.dumps(prepared, default=str, ensure_ascii=False))


def _message_type_preview(messages: list[dict[str, Any]], *, limit: int = 8) -> str:
    preview: list[str] = []
    for idx, message in enumerate(messages[:limit]):
        has_content = "content" in message
        has_tool_calls = bool(message.get("tool_calls"))
        content = message.get("content")
        preview.append(
            f"{idx}:{message.get('role')}:content={has_content}:tool_calls={has_tool_calls}:{type(content).__name__}:"
            f"{_preview_for_log(content, limit=80)}"
        )
    if len(messages) > limit:
        preview.append(f"... total={len(messages)}")
    return " | ".join(preview)


def _estimate_history_chars(messages: list[dict[str, Any]]) -> int:
    total = 0
    for message in messages:
        content = message.get("content")
        if isinstance(content, str):
            total += len(content)
        elif content is not None:
            total += len(_preview_for_log(content, limit=10_000))
        tool_calls = message.get("tool_calls") or []
        if tool_calls:
            total += len(_preview_for_log(tool_calls, limit=10_000))
    return total


def _compact_tool_result(content: str, *, tool_name: str, limit: int = _MAX_TOOL_MESSAGE_CHARS) -> tuple[str, bool]:
    if len(content) <= limit:
        return content, False
    header = (
        f'[tool output compacted: tool="{tool_name}" original_chars={len(content)} '
        f'kept_chars={limit}]\n'
    )
    trailer = "\n... [tool output truncated]"
    budget = max(limit - len(header) - len(trailer), 0)
    compacted = header + content[:budget] + trailer
    return compacted, True


def _extract_completion_message(response: Any) -> tuple[Any | None, str]:
    choices = getattr(response, "choices", None)
    if not choices:
        return None, "missing choices in LLM response"
    first_choice = choices[0]
    message = getattr(first_choice, "message", None)
    if message is None:
        return None, "missing message in LLM response"
    return message, ""


def _normalize_tool_call(tool_call: Any, *, index: int) -> tuple[dict[str, str] | None, str]:
    function = getattr(tool_call, "function", None)
    if function is None:
        return None, f"tool_call[{index}] missing function payload"
    name = str(getattr(function, "name", "") or "").strip()
    if not name:
        return None, f"tool_call[{index}] missing function name"
    tool_id = str(getattr(tool_call, "id", "") or f"tool-{index}")
    arguments = getattr(function, "arguments", "{}")
    if arguments is None:
        arguments = "{}"
    elif not isinstance(arguments, str):
        arguments = json.dumps(arguments, default=str, ensure_ascii=False)
    return {"id": tool_id, "name": name, "arguments": arguments}, ""


def _safe_normalize_chat_content(content: Any) -> str | list[dict] | None:
    """Best-effort normalization for text-only security loops.

    Security subagents do not rely on multimodal content, so any non-string
    payload is stringified before sending it back through a chat-completions
    loop. This avoids provider-specific content objects from being echoed into
    subsequent requests.
    """
    if content is None:
        return None
    if isinstance(content, str):
        return content

    logger.warning(
        "Stringifying non-text chat content for security loop: %s",
        type(content).__name__,
    )
    try:
        normalized = normalize_chat_content(content)
    except ValueError:
        normalized = content

    try:
        return json.dumps(normalized, default=str, ensure_ascii=False)
    except TypeError:
        return str(normalized)


async def run_agent_loop(
    *,
    system_prompt: str,
    tools: list[ToolDef],
    initial_message: str,
    model_name: str = "",
    max_steps: int = 20,
    loop_name: str | None = None,
    no_tool_call_retry_limit: int = 0,
    no_tool_call_reminder: str = "",
    no_tool_call_fallback: dict[str, Any] | None = None,
    llm_error_fallback: dict[str, Any] | None = None,
    max_steps_fallback: dict[str, Any] | None = None,
) -> dict | None:
    """Run an LLM tool-calling loop.

    Returns the keyword-argument dict passed to ``_finish`` by the LLM, or
    ``None`` if the LLM exceeded ``max_steps`` or an unrecoverable error
    occurred. In either fallback case the caller should use deterministic logic.

    The special tool name ``_finish`` signals loop termination; its arguments
    are returned to the caller and never forwarded to a handler.

    Args:
        loop_name: If set, prefixes INFO logs so you can tell which subagent
            is driving the loop (orchestrator, retrieval, trace, etc.).
    """
    try:
        import litellm  # noqa: PLC0415
    except ImportError:
        logger.warning("litellm not installed; security LLM loop unavailable")
        return None

    litellm_exceptions = getattr(litellm, "exceptions", None)
    abort_exceptions = [
        getattr(litellm_exceptions, "UnsupportedParamsError", Exception),
        getattr(litellm_exceptions, "NotFoundError", Exception),
        getattr(litellm_exceptions, "PermissionDeniedError", Exception),
        getattr(litellm_exceptions, "ContextWindowExceededError", Exception),
        getattr(litellm_exceptions, "AuthenticationError", Exception),
        getattr(litellm_exceptions, "BadRequestError", Exception),
        KeyboardInterrupt,
    ]
    abort_exceptions = [exc for exc in abort_exceptions if exc is not Exception]

    model = model_name or _DEFAULT_MODEL
    tool_schemas = [schema for schema, _ in tools]
    handlers: dict[str, Callable] = {
        schema["function"]["name"]: handler for schema, handler in tools
    }
    prefix = f"[{loop_name}] " if loop_name else ""
    tool_names = [schema["function"]["name"] for schema in tool_schemas]

    logger.info(
        "%sLLM tool loop start model=%s max_steps=%d tools=%s",
        prefix,
        model,
        max_steps,
        tool_names,
    )

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": initial_message},
    ]
    no_tool_call_retries = 0
    prepared_messages: list[dict[str, Any]] = []

    for step in range(max_steps):
        try:
            async for attempt in async_retry(logger=logger, abort_exceptions=abort_exceptions):
                with attempt:
                    prepared_messages = _prepare_messages_for_api(messages)
                    logger.info(
                        "%sstep=%d prepared_history messages=%d approx_chars=%d",
                        prefix,
                        step,
                        len(prepared_messages),
                        _estimate_history_chars(prepared_messages),
                    )
                    response = await litellm.acompletion(
                        model=model,
                        messages=prepared_messages,
                        tools=tool_schemas,
                        tool_choice="auto",
                    )
        except Exception as exc:
            try:
                first_message = prepared_messages[0] if prepared_messages else {}
                first_content = first_message.get("content")
                logger.error(
                    "%sLLM request preview first_role=%s first_content_type=%s first_content=%s",
                    prefix,
                    first_message.get("role"),
                    type(first_content).__name__,
                    _preview_for_log(first_content, limit=220),
                )
                logger.error(
                    "%sLLM prepared message summary %s",
                    prefix,
                    _message_type_preview(prepared_messages),
                )
            except Exception:  # noqa: BLE001
                pass
            logger.error("LLM call failed at step %d: %s", step, exc)
            if llm_error_fallback is None:
                return None
            return _build_stop_payload("llm_error", fallback=llm_error_fallback, error=str(exc))

        msg, response_error = _extract_completion_message(response)
        if msg is None:
            logger.warning("%sstep=%d malformed response: %s", prefix, step, response_error)
            if llm_error_fallback is None:
                return None
            return _build_stop_payload("malformed_response", fallback=llm_error_fallback, error=response_error)

        finish_reason = str(getattr(getattr(response, "choices", [None])[0], "finish_reason", "") or "").strip().lower()
        if finish_reason == "length" and not getattr(msg, "tool_calls", None):
            error = "response truncated before any tool call or _finish"
            logger.warning("%sstep=%d malformed response: %s", prefix, step, error)
            if llm_error_fallback is None:
                return None
            return _build_stop_payload("malformed_response", fallback=llm_error_fallback, error=error)

        # Build a serialisable assistant message for history.
        msg_dict: dict[str, Any] = {"role": "assistant"}
        if msg.content:
            msg_dict["content"] = _safe_normalize_chat_content(msg.content)
        normalized_tool_calls: list[dict[str, str]] = []
        raw_tool_calls = getattr(msg, "tool_calls", None) or []
        for idx, tool_call in enumerate(raw_tool_calls):
            normalized_tool_call, tool_error = _normalize_tool_call(tool_call, index=idx)
            if normalized_tool_call is None:
                logger.warning("%sstep=%d malformed tool_call: %s", prefix, step, tool_error)
                if llm_error_fallback is None:
                    return None
                return _build_stop_payload("malformed_response", fallback=llm_error_fallback, error=tool_error)
            normalized_tool_calls.append(normalized_tool_call)
        if normalized_tool_calls:
            msg_dict["tool_calls"] = [
                {
                    "id": tc["id"],
                    "type": "function",
                    "function": {
                        "name": tc["name"],
                        "arguments": tc["arguments"],
                    },
                }
                for tc in normalized_tool_calls
            ]
        if len(msg_dict) > 1:
            messages.append(msg_dict)

        if not normalized_tool_calls:
            logger.info("%sstep=%d no tool_calls", prefix, step)
            if no_tool_call_retries < no_tool_call_retry_limit:
                no_tool_call_retries += 1
                reminder = no_tool_call_reminder or (
                    "You must either call one or more tools to gather evidence or call "
                    "_finish with your current best structured assessment."
                )
                messages.append({"role": "user", "content": reminder})
                logger.info("%sstep=%d retrying after no_tool_calls (%d/%d)", prefix, step, no_tool_call_retries, no_tool_call_retry_limit)
                continue
            logger.info("%sstep=%d no tool_calls; returning fallback", prefix, step)
            if no_tool_call_fallback is None:
                return None
            return _build_stop_payload("no_tool_calls", fallback=no_tool_call_fallback)

        no_tool_call_retries = 0

        for tool_call in normalized_tool_calls:
            name = tool_call["name"]
            try:
                args: dict = json.loads(tool_call["arguments"] or "{}")
            except json.JSONDecodeError as exc:
                if name == "_finish":
                    error = f"_finish returned invalid JSON arguments: {exc}"
                    logger.warning("%sstep=%d malformed response: %s", prefix, step, error)
                    if llm_error_fallback is None:
                        return None
                    return _build_stop_payload("malformed_response", fallback=llm_error_fallback, error=error)
                args = {}
                logger.warning("%sstep=%d tool=%s invalid JSON args: %s", prefix, step, name, exc)

            if name == "_finish":
                logger.info(
                    "%sstep=%d _finish arg_keys=%s preview=%s",
                    prefix,
                    step,
                    list(args.keys()),
                    _preview_for_log(args, limit=360),
                )
                return args

            logger.info(
                "%sstep=%d tool=%s args=%s",
                prefix,
                step,
                name,
                _preview_for_log(args),
            )

            handler = handlers.get(name)
            if handler is None:
                tool_result = f"Unknown tool: {name!r}. Available tools: {list(handlers)}"
            else:
                try:
                    raw = await handler(**args)
                    tool_result = raw if isinstance(raw, str) else json.dumps(raw, default=str)
                except TypeError as exc:
                    # Wrong arguments — surface the error so the LLM can self-correct.
                    tool_result = f"Argument error calling {name!r}: {exc}"
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Tool %r raised %s: %s", name, type(exc).__name__, exc)
                    tool_result = f"Tool error in {name!r}: {exc}"

            tool_result, was_compacted = _compact_tool_result(tool_result, tool_name=name)
            if was_compacted:
                logger.info(
                    "%sstep=%d tool=%s compacted_tool_output chars=%d",
                    prefix,
                    step,
                    name,
                    len(tool_result),
                )

            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tool_call["id"],
                    "content": tool_result,
                }
            )

    logger.warning("Agent loop exceeded max_steps=%d for model %s", max_steps, model)
    if max_steps_fallback is None:
        return None
    return _build_stop_payload("max_steps_exceeded", fallback=max_steps_fallback)


def make_finish_schema(
    description: str,
    properties: dict[str, dict],
    required: list[str] | None = None,
) -> dict:
    """Build an OpenAI-format ``_finish`` tool schema.

    Args:
        description: Human-readable description telling the LLM when to call it.
        properties: JSON Schema property definitions for the finish arguments.
        required: List of required property names (defaults to all keys).
    """
    return {
        "type": "function",
        "function": {
            "name": "_finish",
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required if required is not None else list(properties),
            },
        },
    }
