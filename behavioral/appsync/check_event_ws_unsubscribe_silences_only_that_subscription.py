"""event-ws-unsubscribe-silences-only-that-subscription."""

from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "event-ws-unsubscribe-silences-only-that-subscription"
GROUP = "event-api-realtime"
SERVICES = ["appsync"]

_KEY_MODE = [{"authType": "API_KEY"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _header_protocol(http_host: str, key: str) -> str:
    raw = json.dumps({"host": http_host, "x-api-key": key}).encode()
    return "header-" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _left(ctx, cap: float) -> float:
    """A wait bounded by the check's remaining budget, never below a small floor."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _next_frame(sock, deadline: float):
    """The next non-keep-alive frame as a dict, or None once ``deadline`` passes."""
    import websocket

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        sock.settimeout(remaining)
        try:
            raw = sock.recv()
        except websocket.WebSocketTimeoutException:
            return None
        frame = json.loads(raw)
        if frame.get("type") != "ka":
            return frame


def _await(sock, match, budget_s: float, seen: list) -> dict:
    """The first frame ``match`` accepts; every frame read on the way is kept in ``seen``."""
    deadline = time.monotonic() + budget_s
    while True:
        frame = _next_frame(sock, deadline)
        if frame is None:
            raise AssertionError(f"no matching frame within {budget_s:.0f}s; frames read: {seen!r}")
        seen.append(frame)
        if match(frame):
            return frame


def _open(ctx, ws_url: str, http_host: str, key: str, seen: list):
    """A connection that answered connection_ack; a just-created API's realtime host may reset
    the connection or answer connection_error until it has loaded the API."""
    import websocket

    last = None
    for attempt in range(8):
        sock = None
        try:
            sock = websocket.create_connection(
                ws_url,
                subprotocols=["aws-appsync-event-ws", _header_protocol(http_host, key)],
                sslopt=_sslopt(ctx.http_verify),
                timeout=30,
            )
            sock.send(json.dumps({"type": "connection_init"}))
            answer = _await(
                sock,
                lambda f: f.get("type") in {"connection_ack", "connection_error"},
                _left(ctx, 30),
                seen,
            )
        except (OSError, websocket.WebSocketException) as exc:
            last = repr(exc)
            if sock is not None:
                sock.close()
        else:
            if answer["type"] == "connection_ack":
                return sock
            sock.close()
            last = answer
        if ctx.time_left() is not None and ctx.time_left() < 90:
            break
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"the realtime endpoint never acknowledged a connection: {last!r}")


def _subscribe(ctx, sock, channel: str, auth: dict, prefix: str, seen: list) -> str:
    """Subscribe to ``channel`` and return the acknowledged id; a fresh namespace may need retries."""
    for attempt in range(8):
        sub_id = ctx.unique_name(prefix)
        sock.send(
            json.dumps(
                {"type": "subscribe", "id": sub_id, "channel": channel, "authorization": auth}
            )
        )
        answer = _await(
            sock,
            lambda f, s=sub_id: (
                f.get("id") == s and f.get("type") in {"subscribe_success", "subscribe_error"}
            ),
            _left(ctx, 30),
            seen,
        )
        if answer["type"] == "subscribe_success":
            return sub_id
        if ctx.time_left() is not None and ctx.time_left() < 60:
            break
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"subscription to {channel!r} was never acknowledged: {answer!r}")


def _publish(ctx, http_url: str, key: str, channel: str, event: dict) -> dict:
    """POST one event to the HTTP endpoint; a fresh namespace may answer not-found at first."""
    body = json.dumps({"channel": channel, "events": [json.dumps(event)]}).encode()
    last = None
    for attempt in range(8):
        req = urllib.request.Request(
            http_url,
            data=body,
            method="POST",
            headers={"content-type": "application/json", "x-api-key": key},
        )
        try:
            with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            last = (exc.code, exc.read()[:400])
            if exc.code != 404 or (ctx.time_left() is not None and ctx.time_left() < 60):
                break
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"publishing to {channel!r} was refused: {last!r}")


def _event_of(frame: dict):
    raw = frame.get("event")
    if isinstance(raw, list):
        assert len(raw) == 1, f"one published event arrived as {raw!r}"
        raw = raw[0]
    return json.loads(raw)


@tags("axis:negative-delivery", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Unsubscribing one of two subscriptions to a channel on one socket answers
    unsubscribe_success with its id; later events reach only the subscription still open.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import websocket

    appsync = ctx.client("appsync")
    labels = {"sim2real": CHECK}
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evunsub-")[:50],
        tags=labels,
        eventConfig={
            "authProviders": _KEY_MODE,
            "connectionAuthModes": _KEY_MODE,
            "defaultPublishAuthModes": _KEY_MODE,
            "defaultSubscribeAuthModes": _KEY_MODE,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id, description="sim2real event key")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException")
    )

    namespace = "".join(c if c.isalnum() else "-" for c in ctx.unique_name("ns"))[:50].strip("-")
    appsync.create_channel_namespace(apiId=api_id, name=namespace, tags=labels)
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace),
            "NotFoundException",
        )
    )

    dns = api["dns"]
    assert {"HTTP", "REALTIME"} <= set(dns), f"the Event API published dns {sorted(dns)!r}"
    http_url = ctx.endpoint_url(dns["HTTP"]) + "/event"
    http_host = dns["HTTP"].split("://", 1)[-1].rstrip("/")
    ws_url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    auth = {"x-api-key": key, "host": http_host}
    channel = f"/{namespace}/room"

    seen: list = []
    sock = _open(ctx, ws_url, http_host, key, seen)
    ctx.on_cleanup(sock.close)

    leaving = _subscribe(ctx, sock, channel, auth, "leaving", seen)
    staying = _subscribe(ctx, sock, channel, auth, "staying", seen)
    assert leaving != staying, "the two subscriptions must carry distinct ids"

    first = {"seq": 1, "note": "before unsubscribe"}
    published = _publish(ctx, http_url, key, channel, first)
    assert published.get("failed") == [] and len(published.get("successful", [])) == 1, (
        f"the first publish did not report one successful event: {published!r}"
    )
    got = {}
    while set(got) != {leaving, staying}:
        frame = _await(
            sock,
            lambda f: f.get("type") == "data" and f.get("id") in {leaving, staying},
            _left(ctx, 30),
            seen,
        )
        got[frame["id"]] = _event_of(frame)
    assert got == {leaving: first, staying: first}, (
        f"before unsubscribing, each subscription should receive {first!r}; got {got!r}"
    )

    sock.send(json.dumps({"type": "unsubscribe", "id": leaving}))
    answer = _await(
        sock,
        lambda f: f.get("id") == leaving and f.get("type", "").startswith("unsubscribe"),
        _left(ctx, 30),
        seen,
    )
    assert answer == {"type": "unsubscribe_success", "id": leaving}, (
        f"unsubscribe was answered with {answer!r}, expected unsubscribe_success for its id"
    )

    second = {"seq": 2, "note": "after unsubscribe"}
    started = time.monotonic()
    published = _publish(ctx, http_url, key, channel, second)
    assert published.get("failed") == [] and len(published.get("successful", [])) == 1, (
        f"the second publish did not report one successful event: {published!r}"
    )
    tail: list = []
    delivered = _await(
        sock,
        lambda f: f.get("type") == "data" and f.get("id") == staying,
        _left(ctx, 30),
        tail,
    )
    latency = time.monotonic() - started
    assert _event_of(delivered) == second, (
        f"the open subscription received {delivered!r}, expected {second!r}"
    )

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + min(window, _left(ctx, window))
    while (frame := _next_frame(sock, deadline)) is not None:
        tail.append(frame)
    stray = [f for f in tail if f.get("id") == leaving]
    assert stray == [], f"the unsubscribed id still received frames: {stray!r}"
    sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
