"""Asyncio runtime helpers for the security agent.

This module wraps :func:`asyncio.run` with a teardown sequence that
gracefully shuts down LiteLLM's background ``LoggingWorker`` and cancels
any other pending tasks before closing the event loop.

Why this exists
---------------
``litellm.completion`` (used by every subagent in the security pipeline)
spawns a background ``asyncio.Task`` — the ``LoggingWorker._worker_loop``
— on whichever event loop is running at the time of the first call.
``SecurityAgent.run`` previously used ``asyncio.run(...)`` which builds a
fresh event loop for each invocation and tears it down at the end.  In
multi-worker SEC-bench runs (``--num-workers 3``) each worker thread
calls ``agent.run()`` repeatedly, so each call leaves a never-shutdown
``LoggingWorker`` task behind — which Python's asyncio then logs as::

    ERROR asyncio: Task was destroyed but it is pending!
    task: <Task pending name='Task-32'
        coro=<LoggingWorker._worker_loop() done,
        defined at .../litellm/logging_worker.py:110>>

These warnings are not fatal — the agent has already returned its result
— but they pollute logs and look like leaks.  The fix is to ask LiteLLM
to stop its worker loop before we close ours.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine
from typing import Any, TypeVar

logger = logging.getLogger("security.async_runtime")

T = TypeVar("T")


async def _shutdown_litellm_logging_worker() -> None:
    """Best-effort cancel of LiteLLM's global LoggingWorker task.

    The worker exposes an ``async stop()`` method that cancels the worker
    coroutine plus any in-flight log tasks and awaits their teardown.
    We import lazily so this module remains usable without LiteLLM
    installed (e.g. unit tests for the rest of the security pipeline).
    """
    try:
        from litellm.litellm_core_utils.logging_worker import (  # type: ignore[import-untyped]
            GLOBAL_LOGGING_WORKER,
        )
    except Exception:  # pragma: no cover - litellm always present in prod
        return

    try:
        await GLOBAL_LOGGING_WORKER.stop()
    except Exception as exc:  # pragma: no cover - defensive only
        logger.debug("LiteLLM LoggingWorker.stop() raised: %s", exc)


async def _cancel_pending_tasks(loop: asyncio.AbstractEventLoop) -> None:
    """Cancel and await every task on the loop except this coroutine.

    Mirrors what :func:`asyncio.run` does internally before closing its
    loop, but executed *inside* the loop so we can ``await`` the result
    rather than relying on close-time cancellation that triggers the
    "Task was destroyed but it is pending!" warning.
    """
    current = asyncio.current_task()
    pending = [task for task in asyncio.all_tasks(loop) if task is not current and not task.done()]
    if not pending:
        return
    for task in pending:
        task.cancel()
    # Drain the cancellations.  Errors are swallowed: they're either
    # ``CancelledError`` (expected) or background failures that have
    # nowhere meaningful to surface at this point.
    await asyncio.gather(*pending, return_exceptions=True)


def run_coroutine_with_clean_shutdown(coro: Coroutine[Any, Any, T]) -> T:
    """Run ``coro`` like :func:`asyncio.run`, but flush LiteLLM workers first.

    Used by :meth:`SecurityAgent.run` to avoid the per-call leak of
    LiteLLM's ``LoggingWorker`` background task in multi-worker setups.
    """
    loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(coro)
        finally:
            try:
                loop.run_until_complete(_shutdown_litellm_logging_worker())
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("LiteLLM shutdown helper raised: %s", exc)
            try:
                loop.run_until_complete(_cancel_pending_tasks(loop))
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("Pending-task cancellation raised: %s", exc)
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("asyncgen shutdown raised: %s", exc)
        return result
    finally:
        try:
            asyncio.set_event_loop(None)
        finally:
            loop.close()


__all__ = ["run_coroutine_with_clean_shutdown"]
