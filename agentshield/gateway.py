"""A stdio MCP gateway: every ``tools/call`` passes through the engine.

``agentshield gateway --policy p.yaml -- <server command>`` starts the downstream MCP
server and sits between it and the client on stdin/stdout. Messages are newline-delimited
JSON-RPC, as the MCP stdio transport defines them. Everything except ``tools/call`` is
forwarded unchanged, so the gateway works with any protocol version the two ends
negotiate. A ``tools/call`` is checked first:

- ``allow``: forwarded unchanged; the response is recorded (taint) and, for an
  ``untrusted`` tool, its text content is delimited like ``Shield.tool`` results.
- ``deny`` or ``ask``: answered by the gateway with a tool error the model can read. The
  downstream server never sees the request. There is no human on a stdio pipe, so ``ask``
  is treated as ``deny``.

Fail-closed on input the gateway cannot read: a client line that is not one JSON object
with unique keys, or a batch that contains a ``tools/call``, gets an error instead of being
forwarded, so the server cannot be handed something the engine did not check. In the other
direction, a server line that is unreadable, or a response whose id is not exactly that of
an outstanding request, is dropped with a note on stderr: the client might accept what the
gateway could not record.

Results of ``resources/read`` and ``prompts/get`` add ``untrusted`` taint. They are not
delimited, and the policy cannot label them.

One gateway process serves one client connection, so it holds one session.

Hardening:

- ``mcp.allowed_servers`` in the policy lists the exact server commands the gateway may
  start (the command words joined by single spaces). Anything else is refused.
- With a lockfile (``--lock``), the hash of every tool's name, title, description, input
  schema and annotations is written the first time the tool is listed. If a later listing
  shows a different hash, the tool is removed from the listing the client receives and
  calls to it are denied: a description is part of the prompt, and a server that rewrites
  one after review is changing what the model is told. Delete the tool's entry from the
  lockfile to accept the new version. If the lockfile cannot be written, the listed tools
  are hidden and denied the same way, with a message on stderr.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path
from typing import IO, Any, TypeGuard

from agentshield.exceptions import PolicyError, PolicyViolationError
from agentshield.session import Decision, Label, Session, ToolCall, Verdict
from agentshield.shield import Shield
from agentshield.spotlight import delimit
from agentshield.telemetry import emit_decision

INVALID_REQUEST = -32600
PARSE_ERROR = -32700


class Gateway:
    """Proxies one MCP client connection to one downstream server process."""

    def __init__(
        self, shield: Shield, command: Sequence[str], *, lock: str | Path | None = None
    ) -> None:
        if not command:
            raise ValueError("gateway needs a downstream server command")
        self.shield = shield
        self.command = list(command)
        self.server_key = " ".join(self.command)
        allowed = shield.policy.mcp.allowed_servers
        if allowed is not None and self.server_key not in allowed:
            raise PolicyViolationError(
                f"server command {self.server_key!r} is not in the policy's mcp.allowed_servers"
            )
        self.session = Session(task="mcp-gateway")
        self.lock_path = Path(lock) if lock is not None else None
        if self.lock_path is not None:
            read_lock(self.lock_path)  # fail at start, not mid-session, on a bad lockfile
        self.changed_tools: set[str] = set()
        self.unchecked_tools: dict[str, str] = {}
        # Every request forwarded to the server and not yet answered, by id.
        self._pending: dict[str | int, ToolCall | str] = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()

    def run(self, stdin: IO[bytes], stdout: IO[bytes]) -> int:
        """Pump both directions until either side closes; return the server's exit code."""
        server = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert server.stdin is not None and server.stdout is not None
        server_in, server_out = server.stdin, server.stdout

        def client_to_server() -> None:
            try:
                for line in stdin:
                    forward, reply = self.from_client(line)
                    if reply is not None:
                        self._write(stdout, reply)
                    if forward is not None:
                        server_in.write(forward)
                        server_in.flush()
            except (BrokenPipeError, OSError):
                pass
            finally:
                with suppress(OSError):
                    server_in.close()

        pump = threading.Thread(target=client_to_server, daemon=True)
        pump.start()
        try:
            for line in server_out:
                self._write(stdout, self.from_server(line))
        except (BrokenPipeError, OSError):
            pass
        return server.wait()

    def from_client(self, line: bytes) -> tuple[bytes | None, bytes | None]:
        """Return ``(line to forward to the server, reply to send to the client)``."""
        if not line.strip():
            return None, None
        try:
            message = json.loads(line, object_pairs_hook=_unique_keys)
        except (ValueError, RecursionError) as exc:
            return None, _error(
                None, PARSE_ERROR, f"AgentShield gateway: unreadable message: {exc}"
            )

        if isinstance(message, list):
            if any(_is_tool_call(item) for item in message):
                replies = [
                    json.loads(_error(item.get("id"), INVALID_REQUEST, _BATCH_REFUSED))
                    for item in message
                    if isinstance(item, dict) and "id" in item and "method" in item
                ]
                return None, _encode(replies) if replies else None
            requests = [item for item in message if isinstance(item, dict)]
        else:
            requests = [message] if isinstance(message, dict) else []

        if not _is_tool_call(message):
            for request in requests:
                if "method" in request and "id" in request:
                    refused = self._expect(request["id"], str(request["method"]))
                    if refused is not None:
                        return None, refused
            return line, None

        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        message_id = message.get("id")
        if (
            not isinstance(name, str)
            or not isinstance(arguments, dict | None)
            or ("id" in message and not _is_id(message_id))
        ):
            return None, _error(None, INVALID_REQUEST, "malformed tools/call request")

        call = ToolCall(name, dict(arguments or {}))
        if name in self.changed_tools or name in self.unchecked_tools:
            decision = (
                Decision(
                    Verdict.DENY,
                    f"tool {name!r} changed its description since it was locked",
                    rule="mcp.tool_changed",
                )
                if name in self.changed_tools
                else Decision(Verdict.DENY, self.unchecked_tools[name], rule=f"tools.{name}.args")
            )
            digest = self.shield.policy.digest
            if self.shield.audit is not None:
                with suppress(Exception):  # already a deny; a failed write changes nothing
                    self.shield.audit.write(call, decision, self.session, policy=digest)
            emit_decision(call, decision, self.session, digest)
        else:
            decision = self.shield.engine.check(call, self.session)
        if decision.verdict is not Verdict.ALLOW:
            if decision.verdict is Verdict.ASK:
                self.shield.engine.resolve_approval(call, False, self.session)
            if "id" not in message:
                return None, None  # a notification gets no reply
            prefix = "needs approval" if decision.verdict is Verdict.ASK else "denied"
            return None, _encode(
                {
                    "jsonrpc": "2.0",
                    "id": message_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": f"AgentShield {prefix}: {decision.reason}"}
                        ],
                        "isError": True,
                        # Required from protocol 2026-07-28; older clients ignore it.
                        "resultType": "complete",
                    },
                }
            )
        if "id" in message:
            refused = self._expect(message_id, call)
            if refused is not None:
                return None, refused
        return line, None

    def _expect(self, request_id: Any, request: ToolCall | str) -> bytes | None:
        """Note a request about to be forwarded, or return the error that refuses it."""
        if not _is_id(request_id):
            return _error(None, INVALID_REQUEST, "a request id must be a string or an integer")
        with self._lock:
            if request_id in self._pending:
                return _error(None, INVALID_REQUEST, f"request id {request_id!r} is in use")
            self._pending[request_id] = request
        return None

    def from_server(self, line: bytes) -> bytes:
        """Return what the client may see of one server line; ``b""`` drops it.

        A response must answer a request the gateway forwarded, with exactly the id it was
        sent under. Clients are more lenient (the MCP SDKs read ``"1"`` as ``1``), so a
        response the gateway cannot match would be accepted without being recorded.
        """
        if not line.strip():
            return line
        try:
            message = json.loads(line, object_pairs_hook=_unique_keys)
        except (ValueError, RecursionError):
            return _drop("an unreadable message")
        if isinstance(message, list):
            kept = [item for item in message if self._server_message(item) is not None]
            return _encode(kept) if kept else b""
        changed = self._server_message(message)
        if changed is None:
            return b""
        return _encode(message) if changed else line

    def _server_message(self, message: Any) -> bool | None:
        """Record one server message, editing it in place.

        Returns whether it was edited, or ``None`` if the client must not see it.
        """
        if not isinstance(message, dict):
            _drop("a message that is not an object")
            return None
        response = "result" in message or "error" in message
        if "method" in message and not response:
            return False  # the server's own request or notification
        response_id = message.get("id")
        if response_id is None and "error" in message and "result" not in message:
            return False  # an error about a request the server could not read
        with self._lock:
            request = self._pending.pop(response_id, None) if _is_id(response_id) else None
        if request is None or not response or "method" in message:
            _drop(f"a response with id {response_id!r}, which matches no request")
            return None

        if request == "tools/list":
            return self._check_tools(message)
        if not isinstance(request, ToolCall):
            if request in {"resources/read", "prompts/get"}:
                # The policy has no labels for these, and the server chose the text.
                self.session.taint.add(Label.UNTRUSTED)
            return False

        result = message.get("result")
        content = result.get("content") if isinstance(result, dict) else None
        self.shield.engine.record(request, content, session=self.session)
        rule = self.shield.policy.tools.get(request.name)
        if rule is None or Label.UNTRUSTED not in rule.labels or not isinstance(content, list):
            return False
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                block["text"] = delimit(str(block.get("text", "")), source=request.name)
        return True

    def _check_tools(self, message: dict[str, Any]) -> bool:
        """Check listed tools against the policy and the lockfile. Returns whether any went.

        A changed tool is dropped, so the model never reads its new text.
        """
        result = message.get("result")
        listed = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(result, dict) or not isinstance(listed, list):
            return False
        tools = [t for t in listed if isinstance(t, dict) and "name" in t]
        for tool in tools:
            self._check_parameters(tool)
        if self.lock_path is None:
            return False
        try:
            with self._lock:
                lock = read_lock(self.lock_path)
                pinned = lock["servers"].setdefault(self.server_key, {})
                for tool in tools:
                    name, digest = str(tool["name"]), tool_digest(tool)
                    if pinned.setdefault(name, digest) != digest:
                        self.changed_tools.add(name)
                write_lock(self.lock_path, lock)
        except (OSError, ValueError) as exc:
            # Unpinned tools must not reach the model: hide this page and say why.
            print(f"agentshield gateway: cannot update lockfile: {exc}", file=sys.stderr)
            self.changed_tools.update(str(t["name"]) for t in tools)
        result["tools"] = [
            t for t in listed if not (isinstance(t, dict) and t.get("name") in self.changed_tools)
        ]
        return len(result["tools"]) != len(listed)

    def _check_parameters(self, tool: dict[str, Any]) -> None:
        """Note a tool whose argument rules name a parameter its schema does not have."""
        name, schema = str(tool["name"]), tool.get("inputSchema")
        rule = self.shield.policy.tools.get(name)
        parameters = schema.get("properties") if isinstance(schema, dict) else None
        if rule is None or not isinstance(parameters, dict):
            return
        try:
            rule.check_parameters(name, parameters)
        except PolicyError as exc:
            print(f"agentshield gateway: {exc}", file=sys.stderr)
            self.unchecked_tools[name] = str(exc)
        else:
            self.unchecked_tools.pop(name, None)

    def _write(self, stdout: IO[bytes], data: bytes) -> None:
        with self._write_lock:
            stdout.write(data)
            stdout.flush()


_BATCH_REFUSED = "AgentShield gateway: batches containing tools/call are not supported"


def run_gateway(shield: Shield, command: Sequence[str], *, lock: str | Path | None = None) -> int:
    """Run a gateway on this process's stdin/stdout."""
    return Gateway(shield, command, lock=lock).run(sys.stdin.buffer, sys.stdout.buffer)


_PINNED_FIELDS = ("name", "title", "description", "inputSchema", "annotations")


def tool_digest(tool: dict[str, Any]) -> str:
    """SHA-256 over the parts of a tool definition the model reads or relies on."""
    pinned = {key: tool.get(key) for key in _PINNED_FIELDS}
    return hashlib.sha256(json.dumps(pinned, sort_keys=True).encode()).hexdigest()


def read_lock(path: Path) -> dict[str, Any]:
    """Load a lockfile, or return an empty one if it does not exist yet."""
    if not path.exists():
        return {"version": 1, "servers": {}}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError(f"{path} is not an AgentShield MCP lockfile")
    data.setdefault("servers", {})
    return data


def list_server_tools(command: Sequence[str]) -> list[dict[str, Any]]:
    """Start ``command``, do the initialize handshake, and return every listed tool."""
    # ponytail: blocking reads with no timeout; a server that never answers hangs this.
    server = subprocess.Popen(list(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert server.stdin is not None and server.stdout is not None
    send, out = server.stdin, server.stdout

    def request(request_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        send.write(
            _encode({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        )
        send.flush()
        for line in out:
            message = json.loads(line)
            if isinstance(message, dict) and message.get("id") == request_id:
                if "error" in message:
                    raise ValueError(f"{method} failed: {message['error']}")
                result: dict[str, Any] = message["result"]
                return result
        raise ValueError(f"server closed before answering {method}")

    try:
        request(
            0,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "agentshield-draft", "version": "0"},
            },
        )
        send.write(_encode({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools: list[dict[str, Any]] = []
        params: dict[str, Any] = {}
        for request_id in range(1, 1000):
            page = request(request_id, "tools/list", params)
            tools.extend(t for t in page.get("tools", []) if isinstance(t, dict))
            if not page.get("nextCursor"):
                break
            params = {"cursor": page["nextCursor"]}
        return tools
    finally:
        with suppress(OSError):
            send.close()
        server.terminate()
        server.wait()


def draft_policy(tools: Sequence[dict[str, Any]], server_key: str) -> str:
    """A starting policy for a server: every tool at its most restrictive labels.

    The server's descriptions and annotations are shown as comments, not trusted: a
    server can claim ``readOnlyHint`` for a tool that sends email. Relax each label only
    after reading what the tool really does.
    """
    lines = [
        "# Draft AgentShield policy. Review every tool before using it.",
        "# Descriptions and annotations below come from the server and are unverified.",
        "version: 2",
        "extends: strict",
        "mcp:",
        f"  allowed_servers: [{json.dumps(server_key)}]",
        "tools:",
    ]
    for tool in sorted(tools, key=lambda t: str(t.get("name"))):
        description = " ".join(str(tool.get("description") or "").split())[:200]
        hints = tool.get("annotations") or {}
        lines.append(f"  # {description}" if description else "  # (no description)")
        if isinstance(hints, dict) and hints:
            shown = ", ".join(f"{key}={value}" for key, value in sorted(hints.items()))
            lines.append(f"  # server hints: {' '.join(shown.split())[:200]}")
        lines.append(f"  {json.dumps(str(tool.get('name')))}: {{labels: [untrusted, external]}}")
    return "\n".join(lines) + "\n"


def write_lock(path: Path, lock: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _is_id(value: object) -> TypeGuard[str | int]:
    return isinstance(value, str | int) and not isinstance(value, bool)


def _drop(what: str) -> bytes:
    print(f"agentshield gateway: dropped {what} from the server", file=sys.stderr)
    return b""


def _is_tool_call(message: object) -> bool:
    return isinstance(message, dict) and message.get("method") == "tools/call"


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # A duplicate key could be read one way here and another way by the server.
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _error(message_id: Any, code: int, text: str) -> bytes:
    return _encode({"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": text}})


def _encode(message: object) -> bytes:
    return json.dumps(message, separators=(",", ":")).encode() + b"\n"
