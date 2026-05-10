"""Tests for the asyncio runtime helper used by ``SecurityAgent.run``.

Covers the multi-worker LiteLLM ``LoggingWorker`` cleanup path that
removes ``ERROR asyncio: Task was destroyed but it is pending!`` spam
when running SEC-bench with ``--num-workers > 1``.
"""

from __future__ import annotations

import asyncio
import sys
import threading

import pytest

from minisweagent.security import async_runtime
from minisweagent.security.async_runtime import run_coroutine_with_clean_shutdown


def test_run_coroutine_returns_value():
    async def hello() -> str:
        return "hi"

    assert run_coroutine_with_clean_shutdown(hello()) == "hi"


def test_run_coroutine_propagates_exception():
    class Boom(RuntimeError):
        pass

    async def fail() -> None:
        raise Boom("nope")

    with pytest.raises(Boom):
        run_coroutine_with_clean_shutdown(fail())


def test_run_coroutine_drains_pending_logging_tasks_without_warnings(caplog):
    """Background tasks left over after the main coroutine returns must
    be cancelled and awaited, not abandoned to the loop closer.

    This is the specific scenario LiteLLM's ``LoggingWorker`` triggers:
    a perpetual ``while True`` worker loop schedules a coroutine that
    is still pending when the main coroutine exits.  Without our
    teardown helper, ``loop.close()`` would emit
    ``ERROR asyncio: Task was destroyed but it is pending!`` and leak
    the background coroutine.  With it, the task is cancelled and
    awaited cleanly.
    """

    async def main() -> int:
        async def perpetual() -> None:
            while True:
                await asyncio.sleep(0.01)

            # ``while True`` never returns — used to simulate the
            # LiteLLM LoggingWorker coroutine.
            raise AssertionError("unreachable")

        asyncio.create_task(perpetual())
        await asyncio.sleep(0)
        return 7

    caplog.set_level("ERROR", logger="asyncio")
    assert run_coroutine_with_clean_shutdown(main()) == 7

    asyncio_errors = [
        record
        for record in caplog.records
        if record.name == "asyncio" and "Task was destroyed" in record.getMessage()
    ]
    assert asyncio_errors == []


def test_run_coroutine_invokes_litellm_shutdown_when_module_present(monkeypatch):
    """If LiteLLM is importable, the helper should ``await`` its
    ``GLOBAL_LOGGING_WORKER.stop()``.  We stub the module to assert it
    was called exactly once and avoid pulling in the real LiteLLM in
    the unit test."""

    stop_calls: list[int] = []

    class _Worker:
        async def stop(self) -> None:
            stop_calls.append(1)

    fake_pkg_root = type(sys)("fake_litellm")
    fake_pkg_core = type(sys)("fake_litellm.litellm_core_utils")
    fake_pkg_logging = type(sys)("fake_litellm.litellm_core_utils.logging_worker")
    fake_pkg_logging.GLOBAL_LOGGING_WORKER = _Worker()
    fake_pkg_root.litellm_core_utils = fake_pkg_core
    fake_pkg_core.logging_worker = fake_pkg_logging

    monkeypatch.setitem(sys.modules, "litellm", fake_pkg_root)
    monkeypatch.setitem(sys.modules, "litellm.litellm_core_utils", fake_pkg_core)
    monkeypatch.setitem(
        sys.modules,
        "litellm.litellm_core_utils.logging_worker",
        fake_pkg_logging,
    )

    async def main() -> str:
        return "done"

    assert run_coroutine_with_clean_shutdown(main()) == "done"
    assert stop_calls == [1]


def test_run_coroutine_tolerates_missing_litellm(monkeypatch):
    """No crash when LiteLLM isn't installed (e.g. a slim test env)."""
    monkeypatch.setitem(sys.modules, "litellm", None)

    async def main() -> int:
        return 1

    assert run_coroutine_with_clean_shutdown(main()) == 1


def test_helper_clears_loop_after_run():
    async def main() -> None:
        return None

    run_coroutine_with_clean_shutdown(main())
    # Verify the helper restored the "no current event loop" state on
    # the calling thread (mirrors ``asyncio.run``'s contract so callers
    # that re-enter the helper from the same thread keep getting fresh
    # loops).
    with pytest.raises(RuntimeError):
        asyncio.get_event_loop_policy().get_event_loop().close()


def test_helper_works_from_worker_thread():
    """SEC-bench runs the security agent from a thread pool; the helper
    must be safe to call concurrently from multiple threads."""
    results: list[int] = []
    errors: list[BaseException] = []

    def worker(value: int) -> None:
        async def main() -> int:
            await asyncio.sleep(0)
            return value * 2

        try:
            results.append(run_coroutine_with_clean_shutdown(main()))
        except BaseException as exc:  # pragma: no cover - defensive
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert sorted(results) == [0, 2, 4, 6, 8]


def test_async_runtime_module_exports_run_helper():
    assert hasattr(async_runtime, "run_coroutine_with_clean_shutdown")
