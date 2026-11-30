"""event-websocket-publish-acknowledges-successful-and-failed-indices."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-websocket-publish-acknowledges-successful-and-failed-indices"
GROUP = "event-websocket-publish"
SERVICES = ["appsync"]

# Marks an event without a title as failed; every other event passes through untouched.
_GATE = """
export function onPublish(ctx) {
  return ctx.events.map((e) => (e.payload.title ? e : { ...e, error: 'title missing' }))
}
"""

_MIXED = [{"title": "dawn", "n": 1}, {"n": 2}, {"title": "dusk", "n": 3}]
_CLEAN = [{"title": "noon", "n": 4}, {"title": "eve", "n": 5}]


def _guarded(fn, *gone):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _wait_s(ctx, cap_s):
    """Up to ``cap_s`` seconds, keeping a minute of the budget for teardown; at least 10 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 60))


def _frame(ws, accept, budget_s):
    """Read frames until ``accept`` takes one; fail after ``budget_s`` seconds."""
    import websocket

    deadline = time.monotonic() + budget_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(f"no expected WebSocket frame arrived within {budget_s:.0f}s")
        ws.settimeout(max(1.0, remaining))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            continue
        if accept(msg):
            return msg


def _open(ctx, dns, key):
    """Connect to the real-time endpoint with the API key and wait for connection_ack."""
    import websocket

    proto = base64.urlsafe_b64encode(
        json.dumps({"host": dns["HTTP"], "x-api-key": key}).encode()).decode().rstrip("=")
    verify = ctx.http_verify
    if verify is False:
        sslopt = {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    elif isinstance(verify, str):
        sslopt = {"ca_certs": verify}
    else:
        sslopt = {}
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    # The endpoint answers connection_error not-found until a new API has propagated.
    for attempt in range(10):
        ws = websocket.create_connection(
            url, subprotocols=["aws-appsync-event-ws", f"header-{proto}"], sslopt=sslopt,
            timeout=30)
        ctx.on_cleanup(ws.close)
        ws.send(json.dumps({"type": "connection_init"}))
        reply = _frame(ws, lambda m: m.get("type") != "ka", _wait_s(ctx, 30))
        if reply.get("type") == "connection_ack":
            return ws
        ws.close()
        left = ctx.time_left()
        if left is not None and left < 60:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"the connection was never acknowledged; last frame {reply!r}")


def _subscribe(ctx, ws, dns, key, channel):
    """Subscribe to ``channel``; retried, bounded, while a new namespace propagates."""
    for attempt in range(8):
        sid = f"listen{attempt}"
        ws.send(json.dumps({"type": "subscribe", "id": sid, "channel": channel,
                            "authorization": {"host": dns["HTTP"], "x-api-key": key}}))
        reply = _frame(ws, lambda m, s=sid: m.get("id") == s, _wait_s(ctx, 30))
        if reply.get("type") == "subscribe_success":
            return sid
        left = ctx.time_left()
        if left is not None and left < 60:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"the subscription to {channel!r} was refused: {reply!r}")


def _publish(ctx, ws, dns, key, channel, pub_id, events):
    """Send one WebSocket publish and return the frame answering its id."""
    ws.send(json.dumps({
        "type": "publish", "id": pub_id, "channel": channel,
        "events": [json.dumps(e) for e in events],
        "authorization": {"host": dns["HTTP"], "x-api-key": key},
    }))
    return _frame(ws, lambda m: m.get("id") == pub_id and m.get("type") != "data",
                  _wait_s(ctx, 30))


def _key(payload):
    """A canonical text form of one payload, so deliveries compare by value."""
    return json.dumps(payload, sort_keys=True)


def _drain(ws, sub_id, wanted, budget_s):
    """Every payload delivered to ``sub_id``, in arrival order, until ``wanted`` distinct ones
    arrived or time ran out."""
    import websocket

    seen = []
    deadline = time.monotonic() + budget_s
    while len({_key(p) for p in seen}) < wanted and time.monotonic() < deadline:
        ws.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if msg.get("type") != "data":
            continue
        assert msg.get("id") == sub_id, f"a data frame named an unknown subscription: {msg!r}"
        raw = msg.get("event")
        for item in raw if isinstance(raw, list) else [raw]:
            seen.append(json.loads(item) if isinstance(item, str) else item)
    return seen


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket publish is answered by publish_success naming its id, listing the indices the
    onPublish handler accepted under successful and the ones it marked under failed; only the
    accepted events reach a subscriber, and a clean batch reports no failures.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/channel-namespace-handlers.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing("websocket")
    appsync = ctx.client("appsync")
    labels = {"sim2real": CHECK}
    mode = [{"authType": "API_KEY"}]
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-wspub-"), tags=labels,
        eventConfig={"authProviders": mode, "connectionAuthModes": mode,
                     "defaultPublishAuthModes": mode, "defaultSubscribeAuthModes": mode},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guarded(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real publisher")["apiKey"]["id"]
    ctx.on_cleanup(_guarded(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                            "NotFoundException"))
    ns = "board"
    appsync.create_channel_namespace(apiId=api_id, name=ns, codeHandlers=_GATE, tags=labels)
    ctx.on_cleanup(_guarded(lambda: appsync.delete_channel_namespace(apiId=api_id, name=ns),
                            "NotFoundException"))

    dns = api["dns"]
    channel = f"/{ns}/notices"
    ws = _open(ctx, dns, key)
    sub_id = _subscribe(ctx, ws, dns, key, channel)

    started = time.monotonic()
    mixed = _publish(ctx, ws, dns, key, channel, "pub-mixed", _MIXED)
    assert mixed.get("type") == "publish_success", f"the mixed batch was answered {mixed!r}"
    ok_idx = sorted(s["index"] for s in mixed.get("successful", []))
    assert ok_idx == [0, 2], f"successful indices were {ok_idx!r}, expected [0, 2]: {mixed!r}"
    failed = [{k: f.get(k) for k in ("index", "code", "message")} for f in mixed.get("failed", [])]
    assert failed == [{"index": 1, "code": "CustomError", "message": "title missing"}], (
        f"failed entries were {failed!r}, expected index 1 with the handler's error")
    ids = [e.get("identifier") for e in mixed["successful"] + mixed["failed"]]
    assert all(isinstance(i, str) and i for i in ids) and len(set(ids)) == 3, (
        f"each event needs its own identifier; got {len(set(ids))} distinct of {len(ids)}")

    accepted = {_key(e) for i, e in enumerate(_MIXED) if i in (0, 2)}
    seen = _drain(ws, sub_id, len(accepted), _wait_s(ctx, 60))
    latency = time.monotonic() - started
    # The accepted events arriving bound the window in which a late delivery of the failed one
    # would show up; it is sized from that measured delivery.
    late = _drain(ws, sub_id, len(_MIXED) + 1, max(10.0, 3 * latency))
    delivered = [_key(p) for p in seen + late]
    assert _key(_MIXED[1]) not in delivered, (
        f"the event the handler failed was delivered: {delivered!r}")
    outside = sorted(k for k in delivered if k not in accepted)
    assert outside == [], f"payloads outside the accepted events were delivered: {outside!r}"
    missing = sorted(accepted - set(delivered))
    assert missing == [], f"accepted events never reached the subscriber: {missing!r}"

    clean = _publish(ctx, ws, dns, key, channel, "pub-clean", _CLEAN)
    assert clean.get("type") == "publish_success", f"the clean batch was answered {clean!r}"
    assert clean.get("failed") == [], f"a batch the handler accepts reported failures: {clean!r}"
    clean_idx = sorted(s["index"] for s in clean.get("successful", []))
    assert clean_idx == [0, 1], f"the clean batch acknowledged {clean_idx!r}, expected [0, 1]"
    want = {_key(e) for e in _CLEAN}
    got = {_key(p) for p in _drain(ws, sub_id, len(want), _wait_s(ctx, 60))}
    assert got == want, f"the clean batch delivered {sorted(got)!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
