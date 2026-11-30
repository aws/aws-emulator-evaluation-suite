"""event-ws-connect-unknown-api-key-rejected."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time
import uuid

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-ws-connect-unknown-api-key-rejected"
GROUP = "event-api-realtime"
SERVICES = ["appsync"]


_KEY_ONLY = [{"authType": "API_KEY"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    """``want_s`` capped by the runner's remaining time less a cleanup margin, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 60.0))


def _event_api(ctx, appsync, namespaces: dict):
    """An API-key Event API with the given namespaces (name -> handler code or None) and a key."""
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evrt-")[:50],
        tags={"sim2real": CHECK},
        eventConfig={
            "authProviders": _KEY_ONLY,
            "connectionAuthModes": _KEY_ONLY,
            "defaultPublishAuthModes": _KEY_ONLY,
            "defaultSubscribeAuthModes": _KEY_ONLY,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real realtime client")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException")
    )
    for name, code in namespaces.items():
        extra = {"codeHandlers": code} if code else {}
        appsync.create_channel_namespace(
            apiId=api_id, name=name, tags={"sim2real": CHECK}, **extra
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: appsync.delete_channel_namespace(apiId=api_id, name=n),
                "NotFoundException",
            )
        )
    return api, key


def _header_protocol(auth: dict) -> str:
    """The ``header-`` subprotocol: the authorization object as unpadded base64url JSON."""
    return "header-" + base64.urlsafe_b64encode(json.dumps(auth).encode()).decode().rstrip("=")


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _dial(ctx, websocket, dns: dict, key: str):
    """A raw WebSocket to the API's real-time endpoint, authorized by ``key`` in the subprotocol."""
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    auth = {"host": dns["HTTP"], "x-api-key": key}
    return websocket.create_connection(
        url,
        subprotocols=["aws-appsync-event-ws", _header_protocol(auth)],
        sslopt=_sslopt(ctx.http_verify),
        timeout=30,
    )


class _Feed:
    """One real-time connection; messages read while waiting for another stay in a backlog."""

    def __init__(self, ws, websocket):
        self.ws = ws
        self.lib = websocket
        self.backlog: list = []

    def send(self, msg: dict) -> None:
        self.ws.send(json.dumps(msg))

    def _read(self, until: float):
        """The next non-keep-alive message before monotonic ``until``, or None."""
        while True:
            left = until - time.monotonic()
            if left <= 0:
                return None
            self.ws.settimeout(max(0.2, left))
            try:
                raw = self.ws.recv()
            except self.lib.WebSocketTimeoutException:
                return None
            except self.lib.WebSocketConnectionClosedException as exc:
                raise AssertionError(f"the real-time endpoint closed the connection: {exc!r}")
            msg = json.loads(raw)
            if msg.get("type") != "ka":
                return msg

    def poll(self, match, budget_s: float):
        """The first message ``match`` accepts within ``budget_s``, or None."""
        for i, msg in enumerate(self.backlog):
            if match(msg):
                return self.backlog.pop(i)
        until = time.monotonic() + budget_s
        while True:
            msg = self._read(until)
            if msg is None or match(msg):
                return msg
            self.backlog.append(msg)

    def wait(self, match, budget_s: float) -> dict:
        msg = self.poll(match, budget_s)
        if msg is None:
            kinds = [m.get("type") for m in self.backlog]
            raise AssertionError(f"no matching message in {budget_s:.0f}s; backlog types {kinds!r}")
        return msg

    def drain(self, window_s: float) -> list:
        """The backlog plus every message that arrives over ``window_s`` seconds."""
        got, self.backlog = self.backlog, []
        until = time.monotonic() + window_s
        while True:
            msg = self._read(until)
            if msg is None:
                return got
            got.append(msg)

    def close(self) -> None:
        self.ws.close()


def _connected(ctx, websocket, dns: dict, key: str) -> _Feed:
    """A connection that received ``connection_ack``; a new API's endpoint may refuse at first."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    last = None
    for attempt in range(8):
        ws = None
        try:
            ws = _dial(ctx, websocket, dns, key)
            feed = _Feed(ws, websocket)
            feed.send({"type": "connection_init"})
            reply = feed.poll(lambda m: m.get("type", "").startswith("connection_"), 15.0)
            if reply is not None and reply["type"] == "connection_ack":
                return feed
            last = reply
        except (OSError, websocket.WebSocketException) as exc:
            last = exc
        if ws is not None:
            ws.close()
        if time.monotonic() >= deadline:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the real-time endpoint never acknowledged a connection: {last!r}")


def _subscribe(feed: _Feed, channel: str, auth: dict) -> dict:
    sub_id = uuid.uuid4().hex
    feed.send({"type": "subscribe", "id": sub_id, "channel": channel, "authorization": auth})
    return feed.wait(lambda m: m.get("id") == sub_id, 30.0)


def _subscribed(ctx, feed: _Feed, channel: str, auth: dict) -> str:
    """A live subscription id on ``channel``; a namespace just created may refuse it at first."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    reply = None
    for attempt in range(8):
        reply = _subscribe(feed, channel, auth)
        if reply.get("type") == "subscribe_success":
            return reply["id"]
        if time.monotonic() >= deadline:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"subscribing to {channel!r} never succeeded; last reply {reply!r}")


def _refusal(ctx, websocket, dns: dict, key: str):
    """What the endpoint answers a connection authorized by ``key``: the handshake status, or the
    first message after connection_init and what the socket did next."""
    try:
        ws = _dial(ctx, websocket, dns, key)
    except websocket.WebSocketBadStatusException as exc:
        return {"handshake": exc.status_code}
    try:
        ws.send(json.dumps({"type": "connection_init"}))
        ws.settimeout(30)
        first = json.loads(ws.recv())
        ws.settimeout(15)
        try:
            # read the raw frame: a close frame is reported, not answered on a socket being torn down
            frame = ws.recv_frame()
            after = {"opcode": frame.opcode, "status": int.from_bytes(frame.data[:2], "big")}
        except websocket.WebSocketConnectionClosedException:
            after = "dropped"
        except websocket.WebSocketTimeoutException:
            after = "open"
    finally:
        ws.shutdown()
    return {"handshake": 101, "first": first, "after": after}


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A real-time connection whose header subprotocol carries an API key the Event API does not
    have is refused, while the API's own key is acknowledged on the same endpoint.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    import websocket

    appsync = ctx.client("appsync")
    api, key = _event_api(ctx, appsync, {"lobby": None})
    dns = api["dns"]

    control = _connected(ctx, websocket, dns, key)
    ctx.on_cleanup(control.close)
    _subscribed(ctx, control, "/lobby/hall", {"host": dns["HTTP"], "x-api-key": key})
    control.close()

    stranger = "da2-" + uuid.uuid4().hex[:26]
    assert stranger != key, "the made-up key collided with the API's own key"
    got = _refusal(ctx, websocket, dns, stranger)
    refusal = {
        "type": "connection_error",
        "errors": [{
            "errorType": "UnauthorizedException",
            "message": "You are not authorized to make this call.",
            "errorCode": 401,
        }],
    }
    assert got == {"handshake": 101, "first": refusal, "after": {"opcode": 8, "status": 1000}}, (
        f"a connection with an unknown API key was answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
