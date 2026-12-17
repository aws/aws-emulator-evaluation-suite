"""event-on-publish-handler-reshapes-and-drops-before-subscribers."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-on-publish-handler-reshapes-and-drops-before-subscribers"
GROUP = "event-api-handlers"
SERVICES = ["appsync"]

_API_KEY_MODE = [{"authType": "API_KEY"}]

# The filter drops every event not marked keep=true; each survivor is rewritten to an
# upper-cased label plus the channel path it was published to.
_RESHAPER = """
export function onPublish(ctx) {
  return ctx.events
    .filter((ev) => ev.payload.keep === true)
    .map((ev) => ({ id: ev.id, payload: { tag: ev.payload.label.toUpperCase(), via: ctx.info.channel.path } }));
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, want_s: float) -> float:
    """``want_s`` trimmed to the time the runner has left, keeping a margin for cleanup."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ws_tls(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _http_publish(ctx, dns: dict, key: str, channel: str, payloads: list) -> tuple:
    """POST ``payloads`` to the HTTP publish endpoint; ``(status, decoded body)``."""
    body = json.dumps({"channel": channel, "events": [json.dumps(p) for p in payloads]}).encode()
    req = urllib.request.Request(
        ctx.endpoint_url(dns["HTTP"]) + "/event", data=body, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


class _Socket:
    """A real-time connection whose frames are read once and kept in arrival order."""

    def __init__(self, lib, ws):
        self.lib, self.ws, self.frames = lib, ws, []

    def send(self, frame: dict) -> None:
        try:
            self.ws.send(json.dumps(frame))
        except OSError as exc:
            raise AssertionError(
                f"the connection dropped sending a {frame.get('type')!r} frame ({exc!r}); "
                f"frames read before it: {self.frames[-4:]!r}"
            ) from exc

    def close(self) -> None:
        """Close the socket; one the endpoint already reset needs no closing frame."""
        try:
            self.ws.close()
        except (OSError, self.lib.WebSocketException):
            self.ws.shutdown()

    def pump(self, seconds: float, *, once: bool = False) -> None:
        """Read every non-keep-alive frame that arrives within ``seconds``, or only the next."""
        stop = time.monotonic() + seconds
        while (rest := stop - time.monotonic()) > 0:
            self.ws.settimeout(max(0.2, rest))
            try:
                frame = json.loads(self.ws.recv())
            except self.lib.WebSocketTimeoutException:
                return
            except (OSError, self.lib.WebSocketException) as exc:
                raise AssertionError(
                    f"the connection dropped while reading ({exc!r}); "
                    f"frames read before it: {self.frames[-4:]!r}"
                ) from exc
            if frame.get("type") != "ka":
                self.frames.append(frame)
                if once:
                    return

    def first(self, pick, seconds: float):
        """The first stored or arriving frame ``pick`` accepts within ``seconds``, or None."""
        stop = time.monotonic() + seconds
        while True:
            for frame in self.frames:
                if pick(frame):
                    return frame
            if time.monotonic() >= stop:
                return None
            self.pump(min(1.0, stop - time.monotonic()), once=True)

    def delivered(self, sub_id: str) -> list:
        """The decoded events of every data frame addressed to ``sub_id`` so far."""
        out = []
        for frame in self.frames:
            if frame.get("type") == "data" and frame.get("id") == sub_id:
                raw = frame["event"]
                out.extend(json.loads(e) for e in (raw if isinstance(raw, list) else [raw]))
        return out


def _open(ctx, lib, dns: dict, key: str) -> _Socket:
    """Connect with the key in the header subprotocol and wait for connection_ack (bounded)."""
    auth = base64.urlsafe_b64encode(
        json.dumps({"host": dns["HTTP"], "x-api-key": key}).encode()
    ).decode().rstrip("=")
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    stop = time.monotonic() + _bounded(ctx, 120.0)
    seen = None
    for attempt in range(8):
        try:
            ws = lib.create_connection(
                url, subprotocols=["aws-appsync-event-ws", "header-" + auth],
                sslopt=_ws_tls(ctx.http_verify), timeout=30,
            )
        except (OSError, lib.WebSocketException) as exc:
            seen = exc
        else:
            sock = _Socket(lib, ws)
            sock.send({"type": "connection_init"})
            seen = sock.first(lambda f: f.get("type", "").startswith("connection_"), 15.0)
            if seen is not None and seen["type"] == "connection_ack":
                return sock
            ws.close()
        if time.monotonic() >= stop:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the real-time endpoint never acknowledged the connection: {seen!r}")


def _listen(sock: _Socket, sub_id: str, channel: str, auth: dict) -> str:
    """Subscribe ``sub_id`` to ``channel``; a namespace just created may refuse it at first."""
    answer = None
    for attempt in range(8):
        sid = f"{sub_id}-{attempt}"
        sock.send({"type": "subscribe", "id": sid, "channel": channel, "authorization": auth})
        answer = sock.first(lambda f, s=sid: f.get("id") == s, 20.0)
        if answer == {"type": "subscribe_success", "id": sid}:
            return sid
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"subscribing to {channel!r} never succeeded; last answer {answer!r}")


def _warm(ctx, sock: _Socket, dns: dict, key: str, channel: str, sub_id: str) -> float:
    """Publish kept probes until ``sub_id`` receives one; the latency of the probe that landed."""
    stop = time.monotonic() + _bounded(ctx, 120.0)
    last = None
    for n in range(10):
        label = f"probe{n}"
        sent = time.monotonic()
        last = _http_publish(ctx, dns, key, channel, [{"label": label, "keep": True}])
        if last[0] == 200:
            hit = sock.first(
                lambda f: f.get("type") == "data" and f.get("id") == sub_id
                and any(label in e.lower() for e in (f["event"] if isinstance(f["event"], list)
                                                     else [f["event"]])),
                10.0,
            )
            if hit is not None:
                return time.monotonic() - sent
        if time.monotonic() >= stop:
            break
        time.sleep(2)
    raise AssertionError(f"no probe reached the subscriber on {channel!r}; last publish {last!r}")


def _unprobed(events: list) -> list:
    """Events other than the warm-up probes, which may still trail in."""
    return [e for e in events
            if not str(e.get("label", e.get("tag", ""))).lower().startswith("probe")]


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An onPublish handler that filters and rewrites events delivers only the rewritten survivors,
    reports the filtered ones as published, and an unhandled namespace delivers the batch unchanged.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/channel-namespace-handlers.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    import websocket

    appsync = ctx.client("appsync")
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evshape-")[:50],
        tags={"sim2real": CHECK},
        eventConfig={
            "authProviders": _API_KEY_MODE,
            "connectionAuthModes": _API_KEY_MODE,
            "defaultPublishAuthModes": _API_KEY_MODE,
            "defaultSubscribeAuthModes": _API_KEY_MODE,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real reshaping subscriber")
    key = key["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    suffix = ctx.unique_name("")[-8:].lower()
    shaped_ns, plain_ns = f"shaped{suffix}", f"plain{suffix}"
    appsync.create_channel_namespace(apiId=api_id, name=shaped_ns, codeHandlers=_RESHAPER,
                                     tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name=shaped_ns),
        "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name=plain_ns, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name=plain_ns),
        "NotFoundException"))

    dns = api["dns"]
    auth = {"host": dns["HTTP"], "x-api-key": key}
    shaped, plain = f"/{shaped_ns}/lobby", f"/{plain_ns}/lobby"
    batch = [
        {"label": "alpha", "keep": True},
        {"label": "bravo", "keep": False},
        {"label": "charlie", "keep": True},
        {"label": "delta", "keep": "maybe"},
    ]

    sock = _open(ctx, websocket, dns, key)
    try:
        shaped_id = _listen(sock, "shaped", shaped, auth)
        plain_id = _listen(sock, "plain", plain, auth)
        latency = max(_warm(ctx, sock, dns, key, shaped, shaped_id),
                      _warm(ctx, sock, dns, key, plain, plain_id))
        sock.frames.clear()

        status, body = _http_publish(ctx, dns, key, plain, batch)
        assert status == 200, f"publishing the batch to the unhandled namespace answered {status!r} {body!r}"
        status, shaped_body = _http_publish(ctx, dns, key, shaped, batch)
        assert status == 200, (
            f"publishing the batch through the handler answered {status!r} {shaped_body!r}")

        sock.first(lambda f: len(sock.delivered(plain_id)) >= 4
                   and len(sock.delivered(shaped_id)) >= 2, _bounded(ctx, 60.0))
        sock.pump(max(10.0, 3 * latency))

        unchanged = sorted(_unprobed(sock.delivered(plain_id)), key=lambda e: str(e.get("label")))
        assert unchanged == batch, (
            f"the namespace without a handler delivered {unchanged!r}, expected the batch {batch!r}"
        )
        reshaped = sorted(_unprobed(sock.delivered(shaped_id)), key=lambda e: str(e.get("tag")))
        want = [{"tag": "ALPHA", "via": shaped}, {"tag": "CHARLIE", "via": shaped}]
        assert reshaped == want, (
            f"the handled namespace delivered {reshaped!r}, expected only the rewritten {want!r}"
        )
        indexes = sorted(e.get("index") for e in shaped_body.get("successful", []))
        assert indexes == [0, 1, 2, 3] and shaped_body.get("failed") == [], (
            f"the handled publish reported {shaped_body!r}; a filtered event is not a failed one"
        )
    finally:
        sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
