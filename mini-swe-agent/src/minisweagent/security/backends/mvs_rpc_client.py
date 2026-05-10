"""TCP NDJSON client for the long-lived ``mvs-srv`` sidecar container.

Replaces the per-request ``docker exec`` cold-start path implemented in
:class:`DockerExecMvsClient`.  Talks to the MVS server (see
``mcp-vector-search/docker/mvs_server.py``) over a single host TCP socket.

Wire format
-----------

* Each request and response is a single JSON object terminated by ``\n``.
* Encoding is UTF-8.
* Request schema::

      {"id": "<uuid>", "method": "<name>", "params": {...}}

* Response schema (success)::

      {"id": "<uuid>", "ok": true, "result": {...}}

* Response schema (error)::

      {"id": "<uuid>", "ok": false, "error": "<message>",
       "error_kind": "<kind>", "traceback": "<optional>"}

The client serialises requests on a single connection behind an
``asyncio.Lock`` to keep the protocol trivially correct.  This is fine for
the security agent's request rates (single digits per second) and keeps the
server side simple.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any

from minisweagent.security.backends.mvs_client import MvsClient

logger = logging.getLogger("security.mvs_rpc_client")

_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 7341
_DEFAULT_CONNECT_TIMEOUT = 30.0
_DEFAULT_REQUEST_TIMEOUT = 180.0
_DEFAULT_BOOTSTRAP_TIMEOUT = 900.0


class MvsRpcClient(MvsClient):
    """MvsClient implementation that talks to ``mvs-srv`` over NDJSON/TCP."""

    def __init__(
        self,
        project_root: Path,
        *,
        host: str = _DEFAULT_HOST,
        port: int = _DEFAULT_PORT,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        request_timeout: float = _DEFAULT_REQUEST_TIMEOUT,
        bootstrap_timeout: float = _DEFAULT_BOOTSTRAP_TIMEOUT,
        mvs_repo_path: Path | None = None,
        container_project_root: str = "",
    ) -> None:
        super().__init__(project_root, mvs_repo_path=mvs_repo_path)
        self.host = host or _DEFAULT_HOST
        self.port = int(port or _DEFAULT_PORT)
        self.connect_timeout = float(connect_timeout)
        self.request_timeout = float(request_timeout)
        self.bootstrap_timeout = float(bootstrap_timeout)
        self.container_project_root = container_project_root or str(project_root).replace("\\", "/")
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._io_lock = asyncio.Lock()
        self._bootstrap_ok: bool | None = None

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------

    async def _ensure_connection(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._writer is not None and not self._writer.is_closing() and self._reader is not None:
            return self._reader, self._writer
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
        except (TimeoutError, asyncio.TimeoutError) as exc:
            raise ConnectionError(
                f"connect to mvs server {self.host}:{self.port} timed out after {self.connect_timeout:.0f}s"
            ) from exc
        except OSError as exc:
            raise ConnectionError(
                f"connect to mvs server {self.host}:{self.port} failed: {exc}"
            ) from exc
        self._reader = reader
        self._writer = writer
        return reader, writer

    async def close(self) -> None:
        async with self._io_lock:
            await self._reset_connection()

    async def _reset_connection(self) -> None:
        writer = self._writer
        self._writer = None
        self._reader = None
        if writer is None:
            return
        try:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except (TimeoutError, asyncio.TimeoutError):
                pass
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Single request / response round trip
    # ------------------------------------------------------------------

    async def _request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        op_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        request_id = uuid.uuid4().hex
        body = {"id": request_id, "method": method, "params": params or {}}
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8") + b"\n"
        effective_timeout = float(timeout) if timeout is not None else self.request_timeout

        async with self._io_lock:
            try:
                reader, writer = await self._ensure_connection()
            except ConnectionError as exc:
                return self._make_error_payload(
                    method=method,
                    op_name=op_name or method,
                    error=str(exc),
                    error_kind="connection_failed",
                    context=context,
                )
            try:
                writer.write(encoded)
                await asyncio.wait_for(writer.drain(), timeout=effective_timeout)
                line = await asyncio.wait_for(reader.readline(), timeout=effective_timeout)
            except (TimeoutError, asyncio.TimeoutError):
                await self._reset_connection()
                return self._make_error_payload(
                    method=method,
                    op_name=op_name or method,
                    error=f"TimeoutError: command timed out after {effective_timeout:.0f} seconds",
                    error_kind="timeout",
                    context=context,
                )
            except (ConnectionError, asyncio.IncompleteReadError, OSError) as exc:
                await self._reset_connection()
                return self._make_error_payload(
                    method=method,
                    op_name=op_name or method,
                    error=str(exc),
                    error_kind="connection_lost",
                    context=context,
                )

        if not line:
            await self._reset_connection()
            return self._make_error_payload(
                method=method,
                op_name=op_name or method,
                error="server closed connection before responding",
                error_kind="connection_lost",
                context=context,
            )

        try:
            payload = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return self._make_error_payload(
                method=method,
                op_name=op_name or method,
                error=f"invalid response from mvs server: {exc}",
                error_kind="invalid_response",
                context=context,
            )

        if not isinstance(payload, dict):
            return self._make_error_payload(
                method=method,
                op_name=op_name or method,
                error="response is not a JSON object",
                error_kind="invalid_response",
                context=context,
            )

        return payload

    @staticmethod
    def _make_error_payload(
        *,
        method: str,
        op_name: str,
        error: str,
        error_kind: str,
        context: dict[str, Any] | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error": error,
            "error_kind": error_kind,
            "operation": op_name,
            "method": method,
        }
        if context:
            payload["request_context"] = dict(context)
        return payload

    @staticmethod
    def _payload_status(payload: dict[str, Any]) -> str:
        status = str((payload.get("result") or {}).get("status") or "")
        if status:
            return status
        if payload.get("ok"):
            return "ready"
        kind = str(payload.get("error_kind") or "")
        if kind == "timeout":
            return "timeout"
        return "error"

    @staticmethod
    def _result(payload: dict[str, Any]) -> dict[str, Any]:
        result = payload.get("result")
        return result if isinstance(result, dict) else {}

    # ------------------------------------------------------------------
    # Bootstrap
    # ------------------------------------------------------------------

    async def _ensure_bootstrap(self) -> bool:
        if self._bootstrap_ok is True:
            return self._bootstrap_ok
        payload = await self._request(
            "bootstrap",
            timeout=self.bootstrap_timeout,
            op_name="bootstrap",
            context={"project_root": str(self.project_root)},
        )
        result = self._result(payload)
        self._bootstrap_ok = bool(payload.get("ok")) and bool(result.get("engine_loaded", True))
        if not self._bootstrap_ok:
            reason = (
                payload.get("error")
                or result.get("engine_error")
                or result.get("status")
                or "<unknown>"
            )
            extras: list[str] = []
            kg_error = result.get("kg_error")
            if kg_error:
                extras.append(f"kg_error={kg_error}")
            index_dir = result.get("index_dir")
            if index_dir:
                extras.append(f"index_dir={index_dir}")
            external = result.get("external_index")
            if external is not None:
                extras.append(f"external_index={bool(external)}")
            suffix = (" " + " ".join(extras)) if extras else ""
            logger.warning(
                "MVS RPC bootstrap failed for %s: %s%s",
                self.project_root,
                reason,
                suffix,
            )
        return self._bootstrap_ok

    # ------------------------------------------------------------------
    # Public surface
    # ------------------------------------------------------------------

    async def search_code(
        self,
        query: str,
        limit: int = 8,
        search_mode: str = "hybrid",
        file_extensions: list[str] | None = None,
        language: str | None = None,
    ) -> list[Any]:
        context = {
            "query": query[:120],
            "limit": limit,
            "search_mode": search_mode,
            "language": language or "",
        }
        if not await self._ensure_bootstrap():
            self._record_operation_status(
                "search_code",
                ok=False,
                status="unavailable",
                error="bootstrap_failed",
                error_kind="bootstrap_failed",
                context=context,
            )
            return []
        payload = await self._request(
            "search_code",
            {
                "query": query,
                "limit": int(limit),
                "search_mode": search_mode,
                "language": language,
                "timeout": self.request_timeout,
            },
            op_name="search_code",
            context=context,
        )
        self._record_operation_status(
            "search_code",
            ok=bool(payload.get("ok")),
            status=self._payload_status(payload),
            error=str(payload.get("error") or ""),
            error_kind=str(payload.get("error_kind") or ""),
            context=context,
            result_count=len(self._result(payload).get("results") or []),
        )
        return self._payload_to_evidence(payload)

    async def search_similar(
        self,
        file_path: str,
        function_name: str | None = None,
        limit: int = 8,
    ) -> list[Any]:
        if not (function_name or "").strip():
            logger.info(
                "Skipping MVS RPC search_similar without function_name to avoid whole-file similarity queries: %s",
                file_path,
            )
            self._record_operation_status(
                "search_similar",
                ok=False,
                status="skipped",
                error="function_name_required",
                error_kind="invalid_request",
                context={"file_path": file_path, "limit": limit},
            )
            return []
        context = {
            "file_path": file_path,
            "function_name": function_name or "",
            "limit": limit,
        }
        if not await self._ensure_bootstrap():
            self._record_operation_status(
                "search_similar",
                ok=False,
                status="unavailable",
                error="bootstrap_failed",
                error_kind="bootstrap_failed",
                context=context,
            )
            return []
        payload = await self._request(
            "search_similar",
            {
                "file_path": file_path,
                "function_name": function_name,
                "limit": int(limit),
                "timeout": self.request_timeout,
            },
            op_name="search_similar",
            context=context,
        )
        result = self._result(payload)
        self._record_operation_status(
            "search_similar",
            ok=bool(payload.get("ok")),
            status=self._payload_status(payload),
            error=str(payload.get("error") or ""),
            error_kind=str(payload.get("error_kind") or ""),
            context={
                **context,
                **{
                    key: result.get(key)
                    for key in ("requested_file_path", "resolved_path", "file_exists")
                    if result.get(key) not in (None, "")
                },
            },
            result_count=len(result.get("results") or []),
        )
        return self._payload_to_evidence(payload)

    async def search_hybrid(
        self,
        query: str,
        limit: int = 8,
        strategies: list[str] | None = None,
    ) -> list[Any]:
        return await self.search_code(query, limit=limit, search_mode="hybrid")

    async def kg_query(
        self,
        entity: str,
        relationship: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        if not await self._ensure_bootstrap():
            return {"entity": entity, "relationship": relationship, "results": [], "error": "KG not available"}
        payload = await self._request(
            "kg_query",
            {"entity": entity, "relationship": relationship, "limit": int(limit)},
            op_name="kg_query",
            context={"entity": entity, "relationship": relationship or "", "limit": limit},
        )
        result = self._result(payload)
        if not payload.get("ok"):
            return {
                "entity": entity,
                "relationship": relationship,
                "results": result.get("results") or [],
                "error": str(payload.get("error") or "KG not available"),
            }
        return {
            "entity": result.get("entity", entity),
            "relationship": result.get("relationship", relationship),
            "results": result.get("results") or [],
        }

    async def trace_execution_flow(
        self,
        entry_point: str,
        depth: int = 3,
        direction: str = "outgoing",
    ) -> dict[str, Any]:
        empty = {
            "entry": None,
            "nodes": [],
            "edges": [],
            "paths": [],
            "total_nodes": 0,
            "depth_reached": 0,
            "truncated": False,
        }
        context = {"entry_point": entry_point, "depth": depth, "direction": direction}
        if not await self._ensure_bootstrap():
            self._record_operation_status(
                "trace_execution_flow",
                ok=False,
                status="unavailable",
                error="kg_not_available",
                error_kind="kg_unavailable",
                context=context,
            )
            return {**empty, "error": "KG not available"}
        payload = await self._request(
            "trace_execution_flow",
            {"entry_point": entry_point, "depth": int(depth), "direction": direction},
            op_name="trace_execution_flow",
            context=context,
        )
        result = self._result(payload)
        if not payload.get("ok"):
            self._record_operation_status(
                "trace_execution_flow",
                ok=False,
                status=self._payload_status(payload),
                error=str(payload.get("error") or ""),
                error_kind=str(payload.get("error_kind") or "command_failed"),
                context=context,
            )
            return {**empty, **result, "error": str(payload.get("error") or "KG not available")}
        self._record_operation_status(
            "trace_execution_flow",
            ok=True,
            status="ready",
            context=context,
            result_count=len(result.get("nodes") or []),
        )
        return result or empty

    async def ensure_indexed(
        self,
        project_root: Path | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        payload = await self._request(
            "ensure_indexed",
            {"force": bool(force)},
            timeout=self.bootstrap_timeout,
            op_name="ensure_indexed",
            context={"project_root": str(project_root or self.project_root), "force": force},
        )
        result = self._result(payload)
        if not payload.get("ok"):
            return {
                "ok": False,
                "error": str(payload.get("error") or "ensure_indexed failed"),
                "error_kind": str(payload.get("error_kind") or "command_failed"),
                **result,
            }
        self._bootstrap_ok = None
        return {"ok": True, **result}

    # ------------------------------------------------------------------
    # Result conversion (mirrors DockerExecMvsClient)
    # ------------------------------------------------------------------

    def _payload_to_evidence(self, payload: dict[str, Any] | None) -> list[Any]:
        results = self._result(payload or {}).get("results") or []
        evidence: list[Any] = []
        root = PurePosixPath(self.container_project_root)
        for item in results:
            raw_path = item.get("file_path", "")
            try:
                raw_path = str(PurePosixPath(raw_path).relative_to(root))
            except ValueError:
                raw_path = str(PurePosixPath(raw_path))
            result = SimpleNamespace(
                content=item.get("content", ""),
                file_path=Path(raw_path),
                start_line=item.get("start_line"),
                end_line=item.get("end_line"),
                similarity_score=item.get("similarity_score", 0.0),
                function_name=item.get("function_name"),
                class_name=item.get("class_name"),
                language=item.get("language", ""),
                chunk_type=item.get("chunk_type", "code"),
            )
            evidence.append(self._result_to_evidence(result))
        return evidence
