"""event-publish-with-another-apis-key-rejected."""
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

CHECK = "event-publish-with-another-apis-key-rejected"
GROUP = "event-api-key-scope"
SERVICES = ["appsync"]

_SPACE = "feed"
_CHANNEL = "/feed/room"
_BY_KEY = {"authType": "API_KEY"}
_API_ID = re.compile(r"^[a-z0-9]{26}$")
_KEY_ID = re.compile(r"^da2-[a-z0-9]{26}$")


def _host_shape(kind: str, region: str) -> re.Pattern:
    """A published host: a 26-character label, the endpoint kind and the Region, any domain."""
    return re.compile(
        rf"^[a-z0-9]{{26}}\.{kind}\.{re.escape(region)}\.[A-Za-z0-9.-]+(:[0-9]{{1,5}})?$"
    )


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


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _keyed_api(ctx, appsync, label: str) -> tuple[dict, str]:
    """A new Event API that authorizes everything by API key, its namespace and one key."""
    api = appsync.create_api(
        name=ctx.unique_name(f"sim2real-keyscope-{label}-"),
        eventConfig={
            "authProviders": [_BY_KEY],
            "connectionAuthModes": [_BY_KEY],
            "defaultPublishAuthModes": [_BY_KEY],
            "defaultSubscribeAuthModes": [_BY_KEY],
        },
        tags={"sim2real": CHECK},
    )["api"]
    ctx.on_cleanup(
        _teardown(lambda a=api["apiId"]: appsync.delete_api(apiId=a), "NotFoundException")
    )
    assert _API_ID.match(api["apiId"]), f"CreateApi returned an apiId of {len(api['apiId'])} chars"
    for name, kind in (("HTTP", "appsync-api"), ("REALTIME", "appsync-realtime-api")):
        host = api["dns"].get(name, "")
        assert _host_shape(kind, ctx.region).match(host), (
            f"CreateApi dns.{name} is not a <26 chars>.{kind}.{ctx.region} host: a "
            f"{len(host.split('.')[0])}-char label before {host.split('.')[1:3]!r}"
        )
    appsync.create_channel_namespace(apiId=api["apiId"], name=_SPACE)
    ctx.on_cleanup(
        _teardown(
            lambda a=api["apiId"]: appsync.delete_channel_namespace(apiId=a, name=_SPACE),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api["apiId"], description="sim2real key scope")["apiKey"]
    ctx.on_cleanup(
        _teardown(
            lambda a=api["apiId"], k=key["id"]: appsync.delete_api_key(apiId=a, id=k),
            "NotFoundException",
        )
    )
    assert _KEY_ID.match(key["id"]), (
        f"CreateApiKey returned an id that is not da2- and 26 characters: {len(key['id'])} chars"
    )
    return api, key["id"]


def _post(ctx, url: str, key: str, payloads: list[dict]) -> tuple[int, object]:
    """One HTTP publish of ``payloads`` to the channel; ``(status, decoded body)``."""
    req = urllib.request.Request(
        url,
        method="POST",
        data=json.dumps({"channel": _CHANNEL, "events": [json.dumps(p) for p in payloads]}).encode(),
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")


def _post_once_key_is_live(ctx, url: str, key: str, payload: dict) -> tuple[int, object]:
    """Publish with a key just created; a 401 is retried while the key becomes usable."""
    answer: tuple[int, object] = (0, None)
    for attempt in range(8):
        answer = _post(ctx, url, key, [payload])
        if answer[0] != 401:
            return answer
        time.sleep(min(2 ** attempt, 8))
    return answer


class _Socket:
    """The few RFC 6455 framing steps a subscriber needs: masked text out, text in, pong."""

    def __init__(self, url: str, protocols: list[str], verify) -> None:
        where = urllib.parse.urlsplit(url)
        raw = socket.create_connection((where.hostname, where.port or 443), timeout=20)
        self.sock = _ssl_context(verify).wrap_socket(raw, server_hostname=where.hostname)
        nonce = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(
            (
                f"GET {where.path} HTTP/1.1\r\nHost: {where.netloc}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {nonce}\r\n"
                f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {', '.join(protocols)}\r\n\r\n"
            ).encode()
        )
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            self._fill(time.monotonic() + 20)
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        self.status = int(head.split(b" ", 2)[1])

    def _fill(self, deadline: float) -> None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self.sock.settimeout(left)
        got = self.sock.recv(65536)
        if not got:
            raise EOFError
        self.buf += got

    def _take(self, n: int, deadline: float) -> bytes:
        while len(self.buf) < n:
            self._fill(deadline)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, message: dict, opcode: int = 0x1) -> None:
        body = json.dumps(message).encode() if opcode == 0x1 else message
        mask = os.urandom(4)
        n = len(body)
        if n < 126:
            head = struct.pack("!BB", 0x80 | opcode, 0x80 | n)
        else:
            head = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, n)
        self.sock.sendall(head + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(body)))

    def next_message(self, wait_s: float) -> dict | None:
        """The next JSON text message other than keep-alive; None when ``wait_s`` passes."""
        deadline = time.monotonic() + wait_s
        while True:
            try:
                first, second = self._take(2, deadline)
                size = second & 0x7F
                if size == 126:
                    size = struct.unpack("!H", self._take(2, deadline))[0]
                elif size == 127:
                    size = struct.unpack("!Q", self._take(8, deadline))[0]
                body = self._take(size, deadline)
            except TimeoutError:
                return None
            except EOFError:
                return {"type": "closed"}
            opcode = first & 0x0F
            if opcode == 0x9:
                self.send(body, opcode=0xA)
            elif opcode == 0x8:
                return {"type": "closed"}
            elif opcode == 0x1:
                message = json.loads(body)
                if message.get("type") != "ka":
                    return message

    def close(self) -> None:
        try:
            self.send(struct.pack("!H", 1000), opcode=0x8)
        except OSError:
            pass
        self.sock.close()


def _subscribe(ctx, api: dict, key: str) -> _Socket:
    """A realtime connection on ``api`` subscribed to the channel with ``key``."""
    host = urllib.parse.urlsplit(ctx.endpoint_url(api["dns"]["HTTP"])).netloc
    auth = {"host": host, "x-api-key": key}
    header = base64.urlsafe_b64encode(json.dumps(auth).encode()).decode().rstrip("=")
    url = ctx.endpoint_url(api["dns"]["REALTIME"], websocket=True) + "/event/realtime"
    last: object = None
    for attempt in range(8):
        ws = _Socket(url, ["aws-appsync-event-ws", f"header-{header}"], ctx.http_verify)
        if ws.status == 101:
            ws.send({"type": "connection_init"})
            ack = ws.next_message(20)
            if ack and ack.get("type") == "connection_ack":
                ws.send({"type": "subscribe", "id": "keyscope", "channel": _CHANNEL,
                         "authorization": auth})
                reply = ws.next_message(20)
                if reply and reply.get("type") == "subscribe_success":
                    return ws
                ws.close()
                raise AssertionError(f"the subscribe with the API's own key answered {reply!r}")
            last = ack
        else:
            last = f"HTTP {ws.status}"
        ws.close()
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the API's own key never opened a realtime connection: {last!r}")


def _delivered(message: dict | None) -> list[dict]:
    """The events a data message carries, decoded; nothing for any other message."""
    if not message or message.get("type") != "data":
        return []
    events = message["event"] if isinstance(message["event"], list) else [message["event"]]
    return [json.loads(e) for e in events]


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An API key is honoured only by the Event API that issued it: a live key of one Event API
    is refused with 401 on another's HTTP publish, and that API's subscriber receives nothing.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    appsync = ctx.client("appsync")
    issuer, issuer_key = _keyed_api(ctx, appsync, "a")
    target, target_key = _keyed_api(ctx, appsync, "b")
    issuer_url = ctx.endpoint_url(issuer["dns"]["HTTP"]) + "/event"
    target_url = ctx.endpoint_url(target["dns"]["HTTP"]) + "/event"
    marker = ctx.unique_name("m")

    # The foreign key is live on its own API, so its refusal elsewhere is about scope.
    status, body = _post_once_key_is_live(ctx, issuer_url, issuer_key, {"on": "issuer", "m": marker})
    assert status == 200 and body["failed"] == [], (
        f"the issuing API refused its own key's publish: HTTP {status} {body!r}"
    )

    ws = _subscribe(ctx, target, target_key)
    ctx.on_cleanup(ws.close)

    started = time.monotonic()
    status, body = _post_once_key_is_live(ctx, target_url, target_key, {"on": "own", "m": marker})
    assert status == 200 and body["failed"] == [], (
        f"the target API refused its own key's publish: HTTP {status} {body!r}"
    )
    first = ws.next_message(30)
    latency = time.monotonic() - started
    assert _delivered(first) == [{"on": "own", "m": marker}], (
        f"the subscriber received {first!r} for the own-key publish"
    )

    foreign = {"on": "foreign", "m": marker}
    status, body = _post(ctx, target_url, issuer_key, [foreign])
    refusal = {
        "errorType": "UnauthorizedException",
        "message": "You are not authorized to make this call.",
    }
    assert (status, body) == (401, {"errors": [refusal]}), (
        f"a publish carrying another API's key answered HTTP {status}: {body!r}"
    )
    window_end = time.monotonic() + max(10.0, 3 * latency)
    leaked: list[dict] = []
    while (left := window_end - time.monotonic()) > 0:
        message = ws.next_message(left)
        if message is None:
            break
        leaked += _delivered(message)
    assert leaked == [], f"the refused publish still reached the subscriber: {leaked!r}"

    status, body = _post(ctx, target_url, target_key, [foreign])
    assert status == 200 and [s["index"] for s in body["successful"]] == [0], (
        f"the same publish with the target's own key answered HTTP {status}: {body!r}"
    )
    after = ws.next_message(30)
    assert _delivered(after) == [foreign], (
        f"with the own key restored the subscriber received {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
