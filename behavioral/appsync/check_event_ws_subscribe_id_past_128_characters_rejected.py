"""event-ws-subscribe-id-past-128-characters-rejected."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "event-ws-subscribe-id-past-128-characters-rejected"
GROUP = "event-realtime"
SERVICES = ["appsync"]

_KEY_ONLY = [{"authType": "API_KEY"}]
_ID_LIMIT = 128


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _within(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 45.0))


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    return {"ca_certs": verify} if isinstance(verify, str) else {}


def _id_of(length: int, tag: str) -> str:
    """An id of exactly ``length`` characters from the documented alphabet, distinct per ``tag``."""
    stem = f"{tag}_+-"
    return (stem + "x" * length)[:length]


class _Session:
    """An aws-appsync-event-ws connection; keep-alives are skipped and every frame is kept."""

    def __init__(self, sock):
        self.sock = sock
        self.seen: list = []

    def send(self, message: dict) -> None:
        self.sock.send(json.dumps(message))

    def frames(self, seconds: float, until=None) -> tuple[list, dict | None]:
        import websocket

        end = time.monotonic() + seconds
        got: list = []
        while (left := end - time.monotonic()) > 0:
            self.sock.settimeout(left)
            try:
                frame = json.loads(self.sock.recv())
            except websocket.WebSocketTimeoutException:
                break
            if frame.get("type") == "ka":
                continue
            got.append(frame)
            self.seen.append(frame)
            if until is not None and until(frame):
                return got, frame
        return got, None


def _event_api(ctx, appsync) -> tuple[dict, str, str]:
    """An Event API authorizing by API key, with one channel namespace."""
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evid-"),
        eventConfig={"authProviders": _KEY_ONLY, "connectionAuthModes": _KEY_ONLY,
                     "defaultPublishAuthModes": _KEY_ONLY, "defaultSubscribeAuthModes": _KEY_ONLY},
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id, description="sim2real id-bound key")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    space = "lane" + ctx.unique_name("")[-8:].replace("-", "")
    appsync.create_channel_namespace(apiId=api_id, name=space, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_channel_namespace(apiId=api_id, name=space),
                             "NotFoundException"))
    return api, key, space


def _connect(ctx, api: dict, auth: dict) -> _Session:
    """A session past connection_ack; a just-created Event API may refuse the first handshakes."""
    import websocket

    blob = base64.urlsafe_b64encode(json.dumps(auth).encode("utf-8")).decode("ascii").rstrip("=")
    url = ctx.endpoint_url(api["dns"]["REALTIME"], websocket=True) + "/event/realtime"
    reason = None
    for attempt in range(7):
        try:
            sock = websocket.create_connection(
                url, subprotocols=["aws-appsync-event-ws", f"header-{blob}"],
                sslopt=_sslopt(ctx.http_verify), timeout=30,
            )
        except (OSError, websocket.WebSocketException) as exc:
            reason = repr(exc)
        else:
            session = _Session(sock)
            session.send({"type": "connection_init"})
            got, ack = session.frames(_within(ctx, 30.0),
                                      lambda f: f.get("type") in {"connection_ack", "connection_error"})
            if ack is not None and ack["type"] == "connection_ack":
                return session
            reason = got
            sock.close()
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the Event API realtime endpoint never acknowledged: {reason!r}")


def _publish(ctx, session: _Session, channel: str, body: dict, auth: dict) -> list:
    """Publish one event until AWS acknowledges it; a fresh namespace can answer an error first."""
    trail: list = []
    for attempt in range(8):
        pub_id = f"note-{attempt}"
        session.send({"type": "publish", "id": pub_id, "channel": channel,
                      "events": [json.dumps(body)], "authorization": auth})
        got, ack = session.frames(_within(ctx, 20.0), lambda f, i=pub_id: f.get("id") == i)
        trail.extend(got)
        if ack is not None and ack.get("type") == "publish_success":
            assert ack.get("failed") == [] and len(ack.get("successful", [])) == 1, (
                f"the publish was acknowledged as {ack!r}"
            )
            return trail
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"no publish to {channel!r} was acknowledged; frames {trail!r}")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A subscribe whose id is 128 characters succeeds and receives events; one whose id is 129
    characters is refused with an id-less error, and the connection keeps serving the first.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")

    appsync = ctx.client("appsync")
    api, key, space = _event_api(ctx, appsync)
    assert {"HTTP", "REALTIME"} <= set(api["dns"]), f"the Event API published dns {sorted(api['dns'])!r}"
    auth = {"host": api["dns"]["HTTP"], "x-api-key": key}
    channel = f"/{space}/gate"

    session = _connect(ctx, api, auth)
    ctx.on_cleanup(session.sock.close)

    at_limit = _id_of(_ID_LIMIT, "edge")
    session.send({"type": "subscribe", "id": at_limit, "channel": channel, "authorization": auth})
    got, answer = session.frames(_within(ctx, 30.0), lambda f: f.get("id") == at_limit)
    assert answer == {"type": "subscribe_success", "id": at_limit}, (
        f"the {_ID_LIMIT}-character id was answered {answer!r}; frames {got!r}"
    )

    past_limit = _id_of(_ID_LIMIT + 1, "over")
    session.send({"type": "subscribe", "id": past_limit, "channel": channel, "authorization": auth})
    got, refusal = session.frames(_within(ctx, 30.0), lambda f: f.get("type") != "data")
    expected = {"type": "error", "errors": [{
        "errorType": "UnsupportedOperation",
        "message": "Operation not supported through the realtime channel",
    }]}
    assert refusal == expected, (
        f"the {_ID_LIMIT + 1}-character id was answered {refusal!r}, expected {expected!r}"
    )

    trail = _publish(ctx, session, channel, {"gate": "open"}, auth)
    tail, _ = session.frames(_within(ctx, 10.0))
    delivered = [f for f in trail + tail if f.get("type") == "data"]
    assert [f.get("id") for f in delivered] == [at_limit], (
        f"the published event reached ids {[f.get('id') for f in delivered]!r}"
    )
    carried = delivered[0].get("event")
    assert isinstance(carried, str) and json.loads(carried) == {"gate": "open"}, (
        f"the delivered data frame was {delivered[0]!r}"
    )

    session.send({"type": "unsubscribe", "id": at_limit})
    _, gone = session.frames(_within(ctx, 30.0), lambda f: f.get("id") == at_limit)
    assert gone == {"type": "unsubscribe_success", "id": at_limit}, f"unsubscribe was answered {gone!r}"
    session.sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
