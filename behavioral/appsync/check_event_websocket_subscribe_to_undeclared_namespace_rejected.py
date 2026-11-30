"""event-websocket-subscribe-to-undeclared-namespace-rejected."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-websocket-subscribe-to-undeclared-namespace-rejected"
GROUP = "event-api-realtime"
SERVICES = ["appsync"]

_API_KEY_MODE = [{"authType": "API_KEY"}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, ceiling: float) -> float:
    """A wait bounded by the check's remaining time, never below a short floor."""
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(10.0, min(ceiling, left - 60.0))


def _tls_options(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _header_protocol(auth: dict) -> str:
    """The authorization object as the base64url ``header-`` subprotocol, padding dropped."""
    encoded = base64.urlsafe_b64encode(json.dumps(auth).encode("utf-8")).decode("ascii")
    return "header-" + encoded.rstrip("=")


def _read_until(ws, wanted, budget_s: float) -> tuple[dict | None, list]:
    """Frames up to the first one ``wanted`` accepts; keep-alives are dropped."""
    import websocket

    seen: list = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        ws.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            raw = ws.recv()
        except websocket.WebSocketTimeoutException:
            break
        if not raw:
            continue
        frame = json.loads(raw)
        if frame.get("type") == "ka":
            continue
        if wanted(frame):
            return frame, seen
        seen.append(frame)
    return None, seen


def _open_session(ctx, url: str, auth: dict):
    """Connect and get ``connection_ack``; a just-created key may close the first sockets."""
    import websocket

    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    last = None
    for _ in range(10):
        try:
            ws = websocket.create_connection(
                url,
                subprotocols=["aws-appsync-event-ws", _header_protocol(auth)],
                timeout=15,
                sslopt=_tls_options(ctx),
            )
        except (websocket.WebSocketException, OSError) as exc:
            last = repr(exc)
        else:
            try:
                ws.send(json.dumps({"type": "connection_init"}))
                ack, _ = _read_until(ws, lambda f: f.get("type") == "connection_ack", 10.0)
            except (websocket.WebSocketException, OSError) as exc:
                ack, last = None, repr(exc)
            if ack is not None:
                return ws
            ws.close()
            last = last or "no connection_ack"
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"the real-time endpoint never acknowledged a connection: {last}")


def _subscribe(ws, sub_id: str, channel: str, auth: dict, budget_s: float) -> dict:
    ws.send(json.dumps({"type": "subscribe", "id": sub_id, "channel": channel,
                        "authorization": auth}))
    answer, _ = _read_until(
        ws,
        lambda f: f.get("id") == sub_id and f.get("type") in ("subscribe_success", "subscribe_error"),
        budget_s,
    )
    assert answer is not None, f"no answer to the subscribe with id {sub_id!r} on {channel!r}"
    return answer


def _subscribe_once_served(ctx, ws, base_id: str, channel: str, auth: dict) -> tuple[str, dict]:
    """Subscribe until the new namespace is served, each attempt under a fresh id."""
    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    answer: dict = {}
    for attempt in range(10):
        sub_id = f"{base_id}-{attempt}"
        answer = _subscribe(ws, sub_id, channel, auth, 15.0)
        if answer["type"] == "subscribe_success" or time.monotonic() > deadline:
            return sub_id, answer
        time.sleep(2)
    return sub_id, answer


def _collect(ws, window_s: float) -> list:
    """Every frame but keep-alives that arrives within ``window_s`` seconds."""
    frames: list = []
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        _, seen = _read_until(ws, lambda f: False, max(0.5, deadline - time.monotonic()))
        frames.extend(seen)
    return frames


def _publish_acked(ctx, ws, pub_id: str, channel: str, event: dict, auth: dict):
    """Publish one event until it is acked; a just-created API can answer ResourceNotFound first."""
    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    frames: list = []
    for attempt in range(10):
        attempt_id = f"{pub_id}-{attempt}"
        sent = time.monotonic()
        ws.send(json.dumps({"type": "publish", "id": attempt_id, "channel": channel,
                            "events": [json.dumps(event)], "authorization": auth}))
        ack, seen = _read_until(ws, lambda f, i=attempt_id: f.get("id") == i, 20.0)
        frames.extend(seen)
        unserved = (ack is not None and ack.get("type") == "publish_error"
                    and [e.get("errorType") for e in ack.get("errors", [])]
                    == ["ResourceNotFoundException"])
        if not unserved or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert ack is not None and ack.get("type") == "publish_success", (
        f"the publish to {channel!r} was answered {ack!r}; frames: {frames!r}"
    )
    assert ack.get("failed") == [], f"the publish reported failed events: {ack!r}"
    return sent, ack, frames


def _publish(ctx, ws, pub_id: str, channel: str, event: dict, auth: dict) -> tuple[float, list]:
    """Publish one event; return the seconds until its data frame arrived, and every frame."""
    sent, _, frames = _publish_acked(ctx, ws, pub_id, channel, event, auth)
    if not any(f.get("type") == "data" for f in frames):
        data, seen = _read_until(ws, lambda f: f.get("type") == "data", 20.0)
        frames.extend(seen + ([data] if data else []))
    assert any(f.get("type") == "data" for f in frames), (
        f"no data frame followed the publish to {channel!r}; frames: {frames!r}"
    )
    return time.monotonic() - sent, frames


def _event_api(ctx, appsync) -> tuple[dict, str, str]:
    """An API-key Event API with one namespace; every create registers its delete."""
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evws-"),
        eventConfig={
            "authProviders": _API_KEY_MODE,
            "connectionAuthModes": _API_KEY_MODE,
            "defaultPublishAuthModes": _API_KEY_MODE,
            "defaultSubscribeAuthModes": _API_KEY_MODE,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id, description="sim2real realtime key")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    namespace = "room" + ctx.unique_name("")[:10]
    appsync.create_channel_namespace(apiId=api_id, name=namespace, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace),
        "NotFoundException",
    ))
    return api, key, namespace


def _errors(frame: dict) -> list:
    return [(e.get("errorType"), e.get("message")) for e in frame.get("errors", [])]


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A subscribe to a channel whose namespace the Event API does not have answers subscribe_error
    under its id, and leaves no subscription, while the same connection serves its own namespace.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")

    appsync = ctx.client("appsync")
    api, key, namespace = _event_api(ctx, appsync)
    auth = {"host": api["dns"]["HTTP"], "x-api-key": key}
    url = ctx.endpoint_url(api["dns"]["REALTIME"], websocket=True) + "/event/realtime"
    known = f"/{namespace}/lobby"
    absent_namespace = "nowhere" + ctx.unique_name("")[:10]
    stray = f"/{absent_namespace}/lobby"

    ws = _open_session(ctx, url, auth)
    try:
        control_id, answer = _subscribe_once_served(ctx, ws, "lobby-watch", known, auth)
        assert answer == {"type": "subscribe_success", "id": control_id}, (
            f"the subscribe on the API's own namespace {known!r} was answered {answer!r}"
        )

        refused = _subscribe(ws, "stray-watch", stray, auth, 15.0)
        assert refused.get("type") == "subscribe_error", (
            f"a subscribe to {stray!r}, a namespace never created, was answered {refused!r}"
        )
        # The refusal names its type only: the error entry carries no message member.
        assert refused.get("errors") == [{"errorType": "UnauthorizedException"}], (
            f"the refused subscribe carried errors {refused.get('errors')!r}"
        )

        ws.send(json.dumps({"type": "unsubscribe", "id": "stray-watch"}))
        gone, others = _read_until(ws, lambda f: f.get("id") == "stray-watch", 15.0)
        assert gone is not None and gone.get("type") == "unsubscribe_error", (
            f"unsubscribing the refused id was answered {gone!r}; frames: {others!r}"
        )
        assert _errors(gone) == [("UnknownOperationError", "Unknown operation id stray-watch")], (
            f"unsubscribing the refused id carried errors {_errors(gone)!r}"
        )

        _, frames = _publish(ctx, ws, "lobby-pub", known, {"note": "still served"}, auth)
        data_ids = [f.get("id") for f in frames if f.get("type") == "data"]
        assert data_ids == [control_id], (
            f"the publish to {known!r} reached subscriptions {data_ids!r}, expected only the control"
        )
    finally:
        ws.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
