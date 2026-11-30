"""event-api-http-publish-without-api-key-rejected."""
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

CHECK = "event-api-http-publish-without-api-key-rejected"
GROUP = "event-api-auth"
SERVICES = ["appsync"]

_NAMESPACE = "relay"
_API_ID = re.compile(r"[a-z0-9]{26}")
_KEY_ID = re.compile(r"da2-[a-z0-9]{26}")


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


def _publish(ctx, url, headers, channel, events):
    """POST one publish batch; ``(status, parsed body)`` whatever the status."""
    request = urllib.request.Request(
        url,
        data=json.dumps({"channel": channel, "events": events}).encode(),
        method="POST",
        headers={"content-type": "application/json", **headers},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")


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


def _header_protocol(auth):
    encoded = base64.urlsafe_b64encode(json.dumps(auth).encode()).decode().rstrip("=")
    return f"header-{encoded}"


def _subscriber(ctx, realtime_url, http_host, api_key, channel):
    """A connected, acknowledged subscription on ``channel``; retries only a key not yet live."""
    auth = {"host": http_host, "x-api-key": api_key}
    last = None
    for attempt in range(8):
        sock = _Channel(realtime_url, ["aws-appsync-event-ws", _header_protocol(auth)], ctx.http_verify)
        if sock.status == 101:
            sock.send({"type": "connection_init"})
            reply = sock.receive(20)
            if reply and reply.get("type") == "connection_ack":
                sock.send(
                    {"type": "subscribe", "id": "watch1", "channel": channel, "authorization": auth}
                )
                sock.expect("subscribe_success", 20)
                return sock
            last = reply
        else:
            last = f"HTTP {sock.status}"
        sock.close()
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"a keyed realtime connection never subscribed; last answer {last!r}")


def _events(messages):
    return [json.loads(e) for m in messages if m.get("type") == "data" for e in _as_list(m["event"])]


def _as_list(value):
    return value if isinstance(value, list) else [value]


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An Event API whose publishers authorize with an API key answers 401 to a publish that carries
    no x-api-key, and a live subscriber on the channel receives nothing from it.
    """
    appsync = ctx.client("appsync")
    keyed = {"authType": "API_KEY"}
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evpub-"),
        eventConfig={
            "authProviders": [keyed],
            "connectionAuthModes": [keyed],
            "defaultPublishAuthModes": [keyed],
            "defaultSubscribeAuthModes": [keyed],
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    assert _API_ID.fullmatch(api_id), f"apiId is not 26 lowercase alphanumerics: {api_id!r}"
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    appsync.create_channel_namespace(apiId=api_id, name=_NAMESPACE)
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name=_NAMESPACE),
            "NotFoundException",
        )
    )
    key_id = appsync.create_api_key(apiId=api_id, description="sim2real event publisher")["apiKey"]["id"]
    assert _KEY_ID.fullmatch(key_id), f"the API key id is not da2- and 26 alphanumerics: {key_id!r}"
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException")
    )

    publish_url = ctx.endpoint_url(api["dns"]["HTTP"]) + "/event"
    realtime_url = ctx.endpoint_url(api["dns"]["REALTIME"], websocket=True) + "/event/realtime"
    http_host = urllib.parse.urlsplit(publish_url).netloc
    channel = f"/{_NAMESPACE}/lobby"
    nonce = ctx.unique_name("n")

    sub = _subscriber(ctx, realtime_url, http_host, key_id, channel)
    ctx.on_cleanup(sub.close)

    started = time.monotonic()
    status, body = _publish(
        ctx, publish_url, {"x-api-key": key_id}, channel, [json.dumps({"step": "control", "n": nonce})]
    )
    assert status == 200, f"the keyed control publish answered HTTP {status}: {body!r}"
    assert body["failed"] == [] and [s["index"] for s in body["successful"]] == [0], (
        f"the keyed control publish did not accept its one event: {body!r}"
    )
    first = sub.expect("data", 30)
    latency = time.monotonic() - started
    assert _events([first]) == [{"step": "control", "n": nonce}], (
        f"the subscriber received {first!r}, not the control event"
    )

    status, body = _publish(
        ctx, publish_url, {}, channel, [json.dumps({"step": "unkeyed", "n": nonce})]
    )
    # The refusal carries an errorType and no message member.
    assert (status, body) == (401, {"errors": [{"errorType": "UnauthorizedException"}]}), (
        f"a publish without x-api-key answered HTTP {status}: {body!r}"
    )

    leaked = sub.gather(max(10.0, 3 * latency))
    assert _events(leaked) == [], f"the refused publish still reached the subscriber: {leaked!r}"

    status, body = _publish(
        ctx, publish_url, {"x-api-key": key_id}, channel, [json.dumps({"step": "unkeyed", "n": nonce})]
    )
    assert status == 200 and body["failed"] == [], (
        f"the same publish with x-api-key restored answered HTTP {status}: {body!r}"
    )
    again = sub.expect("data", 30)
    assert _events([again]) == [{"step": "unkeyed", "n": nonce}], (
        f"after the key was restored the subscriber received {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
