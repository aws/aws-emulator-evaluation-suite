"""event-publish-handler-error-reports-partial-batch."""
from __future__ import annotations

import importlib.util
import base64
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-publish-handler-error-reports-partial-batch"
GROUP = "event-api"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]


def _gone_ok(undo, code: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_events(ctx, http_host: str, key: str, channel: str, events: list[str]):
    """POST a batch to the Event API's HTTP endpoint; returns (status, decoded body)."""
    url = ctx.endpoint_url(http_host) + "/event"
    data = json.dumps({"channel": channel, "events": events}).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _open_subscriber(ctx, dns: dict, key: str, channel: str):
    """A WebSocket subscribed to ``channel``, authorized by the API key."""
    import websocket
    auth = {"host": dns["HTTP"], "x-api-key": key}
    proto = base64.urlsafe_b64encode(json.dumps(auth).encode()).decode().rstrip("=")
    verify = ctx.http_verify
    sslopt = {"cert_reqs": ssl.CERT_NONE} if verify is False else (
        {"ca_certs": verify} if isinstance(verify, str) else {}
    )
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    ws = None
    for attempt in range(8):
        # a new API's realtime endpoint can reset connections until it starts serving
        try:
            ws = websocket.create_connection(
                url, subprotocols=["aws-appsync-event-ws", f"header-{proto}"],
                sslopt=sslopt, timeout=30,
            )
            ws.send(json.dumps({"type": "connection_init"}))
            _await(ws, lambda m: m.get("type") == "connection_ack", 30)
            break
        except (OSError, websocket.WebSocketException) as exc:
            if ws is not None:
                ws.close()
            ws = None
            if attempt == 7:
                raise AssertionError(f"the realtime endpoint never accepted a connection: {exc!r}")
            time.sleep(min(2 ** attempt, 8))
    sub_id = str(uuid.uuid4())
    ws.send(json.dumps({
        "type": "subscribe", "id": sub_id, "channel": channel, "authorization": auth,
    }))
    ack = _await(ws, lambda m: m.get("id") == sub_id, 30)
    assert ack.get("type") == "subscribe_success", f"subscribe answered {ack!r}"
    return ws


def _await(ws, match, budget_s: float) -> dict:
    import websocket
    deadline = time.monotonic() + budget_s
    seen = []
    while time.monotonic() < deadline:
        ws.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if match(msg):
            return msg
        seen.append(msg.get("type"))
    raise AssertionError(f"no matching WebSocket message in {budget_s}s; saw types {seen!r}")


def _drain(ws, window_s: float) -> list:
    """Every event payload delivered to the subscriber over ``window_s`` seconds."""
    import websocket
    got: list = []
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        ws.settimeout(max(0.2, deadline - time.monotonic()))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if msg.get("type") == "data":
            raw = msg["event"]
            got.extend(json.loads(e) for e in (raw if isinstance(raw, list) else [raw]))
    return got


def _ready_publish(ctx, http_host: str, key: str, channel: str, events: list[str]):
    """Publish until the new API, key and namespace serve the HTTP endpoint (bounded)."""
    status, body = None, None
    for _ in range(15):
        status, body = _post_events(ctx, http_host, key, channel, events)
        if status == 200:
            return body
        time.sleep(2)
    raise AssertionError(f"publish never succeeded: status={status!r} body={body!r}")


def _live_subscription(ctx, ws, http_host: str, key: str, channel: str) -> float:
    """Publish a probe until the subscriber receives one; returns the last probe's latency."""
    for n in range(10):
        sent = time.monotonic()
        _ready_publish(ctx, http_host, key, channel, [json.dumps({"batch": "probe", "n": n, "ok": True})])
        if any(d.get("batch") == "probe" for d in _drain(ws, 3)):
            return time.monotonic() - sent
    raise AssertionError("the subscriber received none of ten probe events")


_HANDLER = """
export function onPublish(ctx) {
  return ctx.events.map((e) => (e.payload.ok ? e : { ...e, error: 'payload lacks ok' }));
}
"""


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """When an onPublish handler marks one event of a batch with an error, the publish reports
    that index failed and the rest successful, and the subscriber receives only the others.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/channel-namespace-handlers.html
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    appsync = ctx.client("appsync")
    labels = {"sim2real": CHECK}
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evhandler-")[:50], tags=labels,
        eventConfig={
            "authProviders": _KEY_AUTH, "connectionAuthModes": _KEY_AUTH,
            "defaultPublishAuthModes": _KEY_AUTH, "defaultSubscribeAuthModes": _KEY_AUTH,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id, description="sim2real handler key")["apiKey"]["id"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                            "NotFoundException"))
    ns = "screened"
    appsync.create_channel_namespace(apiId=api_id, name=ns, codeHandlers=_HANDLER, tags=labels)
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_channel_namespace(apiId=api_id, name=ns),
                            "NotFoundException"))

    http_host = api["dns"]["HTTP"]
    channel = f"/{ns}/desk"
    _ready_publish(ctx, http_host, key, channel, [json.dumps({"batch": "warm", "ok": True})])
    ws = _open_subscriber(ctx, api["dns"], key, channel)
    ctx.on_cleanup(ws.close)
    latency = _live_subscription(ctx, ws, http_host, key, channel)

    batch = [
        json.dumps({"batch": "mixed", "n": 0, "ok": True}),
        json.dumps({"batch": "mixed", "n": 1}),
        json.dumps({"batch": "mixed", "n": 2, "ok": True}),
    ]
    status, body = _post_events(ctx, http_host, key, channel, batch)
    assert status == 200, f"the mixed batch answered status={status!r} body={body!r}"
    assert sorted(s["index"] for s in body["successful"]) == [0, 2], (
        f"successful indexes in {body!r}, expected 0 and 2"
    )
    failed = body["failed"]
    assert [{k: v for k, v in f.items() if k != "identifier"} for f in failed] == [
        {"code": "CustomError", "index": 1, "message": "payload lacks ok"}
    ], f"failed entries were {failed!r}"
    ids = [f["identifier"] for f in failed] + [s["identifier"] for s in body["successful"]]
    assert all(isinstance(i, str) and i for i in ids) and len(set(ids)) == 3, (
        f"each event should carry its own identifier; got {len(set(ids))} distinct of {len(ids)}"
    )

    delivered: list = []
    deadline = time.monotonic() + 60
    while len([d for d in delivered if d.get("batch") == "mixed"]) < 2 and time.monotonic() < deadline:
        delivered.extend(_drain(ws, 2))
    delivered.extend(_drain(ws, max(10.0, 3 * latency)))
    got = sorted(d["n"] for d in delivered if d.get("batch") == "mixed")
    assert got == [0, 2], f"the subscriber received mixed events {got!r}, expected only 0 and 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
