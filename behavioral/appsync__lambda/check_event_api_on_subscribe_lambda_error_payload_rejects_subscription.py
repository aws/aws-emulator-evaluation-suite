"""event-api-on-subscribe-lambda-error-payload-rejects-subscription."""

from __future__ import annotations

import base64
import io
import json
import os
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-on-subscribe-lambda-error-payload-rejects-subscription"
GROUP = "event-handlers"
SERVICES = ["appsync", "lambda"]

# The subscribe handler refuses any channel whose last segment is "sealed" by returning an error
# payload, and accepts every other channel by returning null.
GATEKEEPER_SRC = """def handler(event, context):
    info = event["info"]
    path = info["channel"]["path"]
    if info["operation"] == "SUBSCRIBE" and path.rstrip("/").split("/")[-1] == "sealed":
        return {"error": "gatekeeper closed " + path}
    return None
"""


def _budget(ctx, cap_s: float) -> float:
    """A monotonic deadline at most ``cap_s`` away and inside the check's remaining budget."""
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, service: str, policy: dict | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-evsub-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": service},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop() -> None:
        for pname in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pname)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(policy))
    return arn


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", source)
    return buf.getvalue()


def _function(ctx, lam, role_arn: str) -> str:
    """Create the gatekeeper function, retrying while Lambda cannot yet assume the new role."""
    name = ctx.unique_name("sim2real-xsvc-evsub-fn-")
    deadline = _budget(ctx, 120.0)
    delay = 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="gate.handler",
                Code={"ZipFile": _zip(GATEKEEPER_SRC)},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() + delay > deadline
            ):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


class _Socket:
    """A minimal RFC 6455 text-frame client over TLS."""

    def __init__(self, url: str, subprotocols: list[str], verify) -> None:
        parts = urllib.parse.urlsplit(url)
        port = parts.port or (443 if parts.scheme == "wss" else 80)
        raw = socket.create_connection((parts.hostname, port), timeout=20)
        if parts.scheme == "wss":
            raw = _tls(verify).wrap_socket(raw, server_hostname=parts.hostname)
        self.sock = raw
        key = base64.b64encode(os.urandom(16)).decode()
        request = (
            f"GET {parts.path or '/'} HTTP/1.1\r\nHost: {parts.netloc}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: {', '.join(subprotocols)}\r\n\r\n"
        )
        self.sock.sendall(request.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            head += chunk
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        assert " 101 " in f"{status_line} ", (
            f"the realtime endpoint refused the WebSocket upgrade: {head[:400]!r}"
        )
        self.buffer = head.split(b"\r\n\r\n", 1)[1]

    def _read(self, n: int) -> bytes:
        while len(self.buffer) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise AssertionError("the realtime endpoint closed the WebSocket")
            self.buffer += chunk
        out, self.buffer = self.buffer[:n], self.buffer[n:]
        return out

    def _frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        head = bytearray([0x80 | opcode])
        if len(payload) < 126:
            head.append(0x80 | len(payload))
        elif len(payload) < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", len(payload))
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", len(payload))
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(head) + mask + body)

    def send(self, message: dict) -> None:
        self._frame(0x1, json.dumps(message).encode())

    def receive(self, deadline: float) -> dict | None:
        """The next JSON text message, or None once ``deadline`` passes."""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                b1, b2 = self._read(2)
            except (socket.timeout, TimeoutError):
                return None
            self.sock.settimeout(20)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack(">H", self._read(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", self._read(8))[0]
            payload = self._read(length)
            opcode = b1 & 0x0F
            if opcode == 0x9:
                self._frame(0xA, payload)
            elif opcode == 0x8:
                return {"type": "socket_closed", "code": payload[:2].hex()}
            elif opcode == 0x1:
                return json.loads(payload.decode())

    def wait_for(self, predicate, deadline: float) -> tuple[dict | None, list]:
        """The first message ``predicate`` accepts, plus every message read on the way."""
        seen = []
        while True:
            message = self.receive(deadline)
            if message is None:
                return None, seen
            seen.append(message)
            if message.get("type") == "socket_closed":
                return None, seen
            if predicate(message):
                return message, seen

    def close(self) -> None:
        try:
            self._frame(0x8, b"")
        except OSError:
            pass  # the server may already have closed its side
        finally:
            self.sock.close()


def _connect(ctx, ws_url: str, auth: dict) -> _Socket:
    """Open the realtime socket and wait for connection_ack, reconnecting while a new API is
    not yet known to the realtime endpoint."""
    deadline = _budget(ctx, 120.0)
    answers, delay = [], 2.0
    for _ in range(10):
        ws = _Socket(ws_url, ["aws-appsync-event-ws", "header-" + _b64url(auth)], ctx.http_verify)
        ws.send({"type": "connection_init"})
        ack, seen = ws.wait_for(
            lambda m: m.get("type") in ("connection_ack", "connection_error"), _budget(ctx, 30.0)
        )
        if ack is not None and ack.get("type") == "connection_ack":
            ctx.on_cleanup(ws.close)
            return ws
        ws.close()
        answers.append(seen[:1])
        if time.monotonic() + delay > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError(f"the realtime WebSocket never acknowledged the connection: {answers!r}")


def _api_not_yet_known(reply: dict) -> bool:
    """The answer a realtime node gives before it has learned of a just-created API."""
    return reply.get("type") == "subscribe_error" and [
        e.get("errorType") for e in reply.get("errors") or []
    ] == ["ResourceNotFoundException"]


def _subscribe(ctx, ws: _Socket, channel: str, auth: dict, label: str, settled):
    """Subscribe under fresh ids until ``settled(reply)``; returns (reply, id, every reply)."""
    deadline = _budget(ctx, 150.0)
    replies, delay = [], 2.0
    for attempt in range(10):
        sub_id = f"{label}{attempt}"
        ws.send({"type": "subscribe", "id": sub_id, "channel": channel, "authorization": auth})
        reply, _ = ws.wait_for(lambda m, s=sub_id: m.get("id") == s, _budget(ctx, 30.0))
        replies.append(reply)
        if settled(reply) or time.monotonic() + delay > deadline:
            return reply, sub_id, replies
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    return replies[-1], sub_id, replies


def _publish(ctx, http_url: str, api_key: str, channel: str, body: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        http_url,
        method="POST",
        data=json.dumps({"channel": channel, "events": [json.dumps(body)]}).encode(),
        headers={"content-type": "application/json", "x-api-key": api_key},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {"raw": exc.read().decode("utf-8", "replace")}


def _tls(verify):
    """A TLS context for the target: off when verify is False, else trusting its bundle when named."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A direct REQUEST_RESPONSE onSubscribe Lambda that returns an error payload refuses the
    subscription and nothing published there reaches it, while a null return admits the twin.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/writing-event-handlers.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    """
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_role = _role(ctx, iam, "lambda.amazonaws.com", None)
    fn_arn = _function(ctx, lam, fn_role)
    ds_role = _role(
        ctx,
        iam,
        "appsync.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "lambda:InvokeFunction",
                    "Resource": [fn_arn, f"{fn_arn}:*"],
                }
            ],
        },
    )

    api_key_mode = [{"authType": "API_KEY"}]
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-evsub-"),
        eventConfig={
            "authProviders": api_key_mode,
            "connectionAuthModes": api_key_mode,
            "defaultPublishAuthModes": api_key_mode,
            "defaultSubscribeAuthModes": api_key_mode,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )

    ds_name = ctx.unique_name("gate_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=ds_name,
        type="AWS_LAMBDA",
        serviceRoleArn=ds_role,
        lambdaConfig={"lambdaFunctionArn": fn_arn},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=ds_name), "NotFoundException"
        )
    )
    namespace = ctx.unique_name("gated-")
    created = appsync.create_channel_namespace(
        apiId=api_id,
        name=namespace,
        handlerConfigs={
            "onSubscribe": {
                "behavior": "DIRECT",
                "integration": {
                    "dataSourceName": ds_name,
                    "lambdaConfig": {"invokeType": "REQUEST_RESPONSE"},
                },
            }
        },
        tags={"sim2real": CHECK},
    )["channelNamespace"]
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace),
            "NotFoundException",
        )
    )
    sub_handler = (created.get("handlerConfigs") or {}).get("onSubscribe") or {}
    assert sub_handler.get("behavior") == "DIRECT", (
        f"the namespace did not keep a DIRECT onSubscribe handler: {sub_handler!r}"
    )

    dns = appsync.get_api(apiId=api_id)["api"].get("dns") or {}
    assert dns.get("HTTP") and dns.get("REALTIME"), f"the Event API published no endpoints: {dns!r}"
    http_url = ctx.endpoint_url(dns["HTTP"]) + "/event"
    ws_url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    http_host = urllib.parse.urlsplit(http_url).netloc
    auth = {"host": http_host, "x-api-key": api_key}

    ws = _connect(ctx, ws_url, auth)

    # Positive control: the null-returning branch admits the open channel. Early subscribes may
    # fail while the new API and the data source role's invoke permission propagate.
    open_channel = f"/{namespace}/open"
    reply, admitted, tries = _subscribe(
        ctx,
        ws,
        open_channel,
        auth,
        "open",
        lambda r: r is not None and r.get("type") == "subscribe_success",
    )
    assert reply is not None and reply.get("type") == "subscribe_success", (
        f"the null-returning onSubscribe handler never admitted {open_channel}: {tries!r}"
    )

    # The refused leg: the same handler returns an error payload for the sealed channel.
    sealed_channel = f"/{namespace}/sealed"
    refusal, refused_id, tries = _subscribe(
        ctx,
        ws,
        sealed_channel,
        auth,
        "sealed",
        lambda r: r is not None and not _api_not_yet_known(r),
    )
    assert refusal is not None and refusal.get("type") == "subscribe_error", (
        f"an error payload from onSubscribe must refuse the subscription, got {tries!r}"
    )
    errors = refusal.get("errors") or []
    assert [(e.get("errorType"), e.get("message")) for e in errors] == [
        ("CustomErrorException", f"gatekeeper closed {sealed_channel}")
    ], f"the refusal did not carry the handler's error message: {errors!r}"

    # Effect absent: publish to the sealed channel first, then to the open one; once the open
    # event arrives, nothing for the refused subscription id may have arrived on this socket.
    marker = ctx.unique_name("evt-")
    status, body = _publish(ctx, http_url, api_key, sealed_channel, {"to": "sealed", "m": marker})
    assert status == 200 and len(body.get("successful") or []) == 1, (
        f"publishing to {sealed_channel} failed: {status!r} {body!r}"
    )
    status, body = _publish(ctx, http_url, api_key, open_channel, {"to": "open", "m": marker})
    assert status == 200 and len(body.get("successful") or []) == 1, (
        f"publishing to {open_channel} failed: {status!r} {body!r}"
    )
    delivered, seen = ws.wait_for(
        lambda m: m.get("type") == "data" and m.get("id") == admitted, _budget(ctx, 60.0)
    )
    assert delivered is not None, f"the admitted subscription received nothing; got {seen!r}"
    event = delivered.get("event")
    assert isinstance(event, str) and json.loads(event) == {"to": "open", "m": marker}, (
        f"the admitted subscriber did not get the open-channel event: {delivered!r}"
    )
    leaked = [m for m in seen if m.get("id") == refused_id and m.get("type") == "data"]
    assert leaked == [], f"the refused subscription received events: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
