"""graphql-realtime-stop-ends-only-the-stopped-subscription."""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-realtime-stop-ends-only-the-stopped-subscription"
GROUP = "graphql-realtime-delivery"
SERVICES = ["appsync"]

_SDL = """
type Note { id: ID! body: String }
type Query { note(id: ID!): Note }
type Mutation { addNote(id: ID!, body: String!): Note }
type Subscription { onAddNote: Note @aws_subscribe(mutations: ["addNote"]) }
"""

_ECHO_ARGS = """
export function request(ctx) { return { payload: ctx.args }; }
export function response(ctx) { return ctx.result; }
"""

_ADD = "mutation Add($id: ID!, $body: String!) { addNote(id: $id, body: $body) { id body } }"
_WATCH = "subscription { onAddNote { id body } }"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(verify):
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _graphql(ctx, url, api_key, query, variables):
    """POST one GraphQL operation with the API key; ``(status, parsed body)``."""
    request = urllib.request.Request(
        url,
        data=json.dumps({"query": query, "variables": variables}).encode(),
        method="POST",
        headers={"content-type": "application/json", "x-api-key": api_key},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


class _Channel:
    """A minimal RFC 6455 client: text frames out, JSON messages in."""

    def __init__(self, url, protocols, verify, timeout_s=20.0):
        parts = urllib.parse.urlsplit(url)
        secure = parts.scheme == "wss"
        conn = socket.create_connection(
            (parts.hostname, parts.port or (443 if secure else 80)), timeout=timeout_s
        )
        self._sock = _tls(verify).wrap_socket(conn, server_hostname=parts.hostname) if secure else conn
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        request = (
            f"GET {target} HTTP/1.1\r\nHost: {parts.netloc}\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n"
            f"Sec-WebSocket-Protocol: {', '.join(protocols)}\r\n\r\n"
        )
        self._sock.sendall(request.encode())
        self._pending = b""
        deadline = time.monotonic() + timeout_s
        while b"\r\n\r\n" not in self._pending:
            self._read(deadline)
        head, self._pending = self._pending.split(b"\r\n\r\n", 1)
        self.status = int(head.split(b"\r\n", 1)[0].split()[1])

    def _read(self, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self._sock.settimeout(remaining)
        chunk = self._sock.recv(65536)
        if not chunk:
            raise EOFError
        self._pending += chunk

    def _have(self, n, deadline):
        while len(self._pending) < n:
            self._read(deadline)

    def _frame(self, deadline):
        self._have(2, deadline)
        first, second = self._pending[0], self._pending[1]
        size, offset = second & 0x7F, 2
        if size == 126:
            self._have(4, deadline)
            size, offset = struct.unpack(">H", self._pending[2:4])[0], 4
        elif size == 127:
            self._have(10, deadline)
            size, offset = struct.unpack(">Q", self._pending[2:10])[0], 10
        self._have(offset + size, deadline)
        body = self._pending[offset : offset + size]
        self._pending = self._pending[offset + size :]
        return first & 0x0F, bool(first & 0x80), body

    def _write(self, opcode, data):
        mask = os.urandom(4)
        size = len(data)
        if size < 126:
            head = bytes([0x80 | opcode, 0x80 | size])
        elif size < 65536:
            head = bytes([0x80 | opcode, 0x80 | 126]) + struct.pack(">H", size)
        else:
            head = bytes([0x80 | opcode, 0x80 | 127]) + struct.pack(">Q", size)
        self._sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def send(self, message):
        self._write(0x1, json.dumps(message).encode())

    def receive(self, timeout_s):
        """The next JSON message, ``{"type": "closed"}`` once the server ends it, None on timeout."""
        deadline = time.monotonic() + timeout_s
        fragments = []
        while True:
            try:
                opcode, final, body = self._frame(deadline)
            except TimeoutError:
                return None
            except EOFError:
                return {"type": "closed"}
            if opcode == 0x9:
                self._write(0xA, body)
            elif opcode == 0x8:
                return {"type": "closed"}
            elif opcode in (0x0, 0x1, 0x2):
                fragments.append(body)
                if final:
                    return json.loads(b"".join(fragments))

    def gather(self, timeout_s):
        """Every non-keep-alive message that arrives within ``timeout_s``."""
        deadline = time.monotonic() + timeout_s
        seen = []
        while (left := deadline - time.monotonic()) > 0:
            message = self.receive(left)
            if message is None:
                break
            if message.get("type") != "ka":
                seen.append(message)
            if message.get("type") == "closed":
                break
        return seen

    def expect(self, kind, timeout_s):
        """The first message of type ``kind``; raises quoting what came instead."""
        deadline = time.monotonic() + timeout_s
        seen = []
        while (left := deadline - time.monotonic()) > 0:
            message = self.receive(left)
            if message is None:
                break
            if message.get("type") == kind:
                return message
            if message.get("type") != "ka":
                seen.append(message)
            if message.get("type") == "closed":
                break
        raise AssertionError(f"no {kind!r} message within {timeout_s}s; received {seen!r}")

    def close(self):
        try:
            self._write(0x8, struct.pack(">H", 1000))
            self._sock.close()
        except OSError:
            pass


_API_ID = re.compile(r"[a-z0-9]{26}")
_KEY_ID = re.compile(r"da2-[a-z0-9]{26}")


def _assert_uris(uris):
    """GRAPHQL is an https appsync-api host and REALTIME a wss appsync-realtime-api host under one
    endpoint label, both serving /graphql."""
    assert set(uris) >= {"GRAPHQL", "REALTIME"}, f"uris lacks GRAPHQL or REALTIME: {sorted(uris)!r}"
    graphql = urllib.parse.urlsplit(uris["GRAPHQL"])
    realtime = urllib.parse.urlsplit(uris["REALTIME"])
    g_labels = graphql.hostname.split(".")
    r_labels = realtime.hostname.split(".")
    assert (graphql.scheme, g_labels[1], graphql.path) == ("https", "appsync-api", "/graphql"), (
        f"GRAPHQL uri is not https://<label>.appsync-api.../graphql: {uris['GRAPHQL']!r}"
    )
    assert (realtime.scheme, r_labels[1], realtime.path) == ("wss", "appsync-realtime-api", "/graphql"), (
        f"REALTIME uri is not wss://<label>.appsync-realtime-api.../graphql: {uris['REALTIME']!r}"
    )
    assert g_labels[0] == r_labels[0], "GRAPHQL and REALTIME hosts carry different endpoint labels"


def _note_api(ctx, appsync):
    """An API_KEY GraphQL API whose addNote mutation echoes its arguments; ``(uris, key)``."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-rtstop-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    assert _API_ID.fullmatch(api_id), f"apiId is not 26 lowercase alphanumerics: {api_id!r}"
    _assert_uris(api["uris"])
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    for _ in range(25):
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"the schema did not build: {state!r}"
    appsync.create_data_source(apiId=api_id, name="echo", type="NONE")
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name="echo"), "NotFoundException")
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="addNote", dataSourceName="echo",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_ECHO_ARGS,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="addNote"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id, description="sim2real realtime client")["apiKey"]["id"]
    assert _KEY_ID.fullmatch(key), f"the API key id is not da2- and 26 alphanumerics: {key!r}"
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    return api["uris"], key


def _realtime_url(ctx, uris, header):
    encoded = base64.b64encode(json.dumps(header).encode()).decode()
    query = urllib.parse.urlencode({"header": encoded, "payload": "e30="})
    return f"{ctx.endpoint_url(uris['REALTIME'], websocket=True)}?{query}"


def _acked(ctx, uris, header):
    """A realtime connection authorized by ``header``, acknowledged; retries a key not yet live."""
    last = None
    for attempt in range(8):
        sock = _Channel(_realtime_url(ctx, uris, header), ["graphql-ws"], ctx.http_verify)
        if sock.status == 101:
            sock.send({"type": "connection_init"})
            reply = sock.receive(20)
            if reply and reply.get("type") == "connection_ack":
                return sock
            last = reply
        else:
            last = f"HTTP {sock.status}"
        sock.close()
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"a keyed realtime connection was never acknowledged; last answer {last!r}")


def _start(sock, sub_id, header):
    sock.send(
        {
            "id": sub_id,
            "type": "start",
            "payload": {
                "data": json.dumps({"query": _WATCH, "variables": {}}),
                "extensions": {"authorization": header},
            },
        }
    )
    ack = sock.expect("start_ack", 30)
    assert ack.get("id") == sub_id, f"start_ack named subscription {ack.get('id')!r}, not {sub_id!r}"


def _data_for(messages, sub_id):
    return [m["payload"]["data"] for m in messages if m.get("type") == "data" and m.get("id") == sub_id]


def _collect_until(sock, want_ids, timeout_s):
    """Messages until a data message has arrived for every id in ``want_ids``."""
    deadline = time.monotonic() + timeout_s
    seen = []
    while not all(_data_for(seen, i) for i in want_ids):
        left = deadline - time.monotonic()
        message = sock.receive(left) if left > 0 else None
        assert message is not None and message.get("type") != "closed", (
            f"not every subscription in {want_ids!r} received data within {timeout_s}s: {seen!r}"
        )
        if message.get("type") != "ka":
            seen.append(message)
    return seen


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Two subscriptions on one realtime connection each receive a mutation under their own id;
    after stop is answered with complete, only the subscription still open receives the next one.
    """
    appsync = ctx.client("appsync")
    uris, key = _note_api(ctx, appsync)
    graphql_url = ctx.endpoint_url(uris["GRAPHQL"])
    header = {"host": urllib.parse.urlsplit(graphql_url).netloc, "x-api-key": key}

    sock = _acked(ctx, uris, header)
    ctx.on_cleanup(sock.close)
    _start(sock, "alpha", header)
    _start(sock, "beta", header)

    first = ctx.unique_name("note-")
    started = time.monotonic()
    status, body = _graphql(ctx, graphql_url, key, _ADD, {"id": first, "body": "one"})
    assert status == 200 and body.get("data") == {"addNote": {"id": first, "body": "one"}}, (
        f"the first mutation answered HTTP {status}: {body!r}"
    )
    seen = _collect_until(sock, ["alpha", "beta"], 30)
    latency = time.monotonic() - started
    seen += sock.gather(max(10.0, 3 * latency))
    expected_first = {"onAddNote": {"id": first, "body": "one"}}
    for sub_id in ("alpha", "beta"):
        got = _data_for(seen, sub_id)
        assert got == [expected_first], (
            f"subscription {sub_id!r} received {got!r}, expected exactly [{expected_first!r}]"
        )

    sock.send({"type": "stop", "id": "alpha"})
    done = sock.expect("complete", 30)
    assert done.get("id") == "alpha", f"stop alpha was answered with {done!r}"

    second = ctx.unique_name("note-")
    status, body = _graphql(ctx, graphql_url, key, _ADD, {"id": second, "body": "two"})
    assert status == 200 and body.get("data") == {"addNote": {"id": second, "body": "two"}}, (
        f"the second mutation answered HTTP {status}: {body!r}"
    )
    after = _collect_until(sock, ["beta"], 30)
    after += sock.gather(max(10.0, 3 * latency))
    expected_second = {"onAddNote": {"id": second, "body": "two"}}
    assert _data_for(after, "beta") == [expected_second], (
        f"the open subscription beta received {_data_for(after, 'beta')!r} after the stop, "
        f"expected exactly [{expected_second!r}]"
    )
    assert _data_for(after, "alpha") == [], (
        f"the stopped subscription alpha still received {_data_for(after, 'alpha')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
