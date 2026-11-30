"""event-namespace-iam-publish-mode-refuses-api-key."""
from __future__ import annotations

import importlib.util
import base64
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-namespace-iam-publish-mode-refuses-api-key"
GROUP = "event-api"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]
_IAM_AUTH = [{"authType": "AWS_IAM"}]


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


def _post_signed(ctx, http_host: str, channel: str, events: list[str]):
    """POST a batch signed with SigV4 for appsync, using the run's own keys."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    url = ctx.endpoint_url(http_host) + "/event"
    data = json.dumps({"channel": channel, "events": events})
    signed = AWSRequest(method="POST", url=url, data=data,
                        headers={"content-type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data.encode(), method="POST",
                                 headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _until_ok(send) -> dict:
    """Repeat ``send`` until it answers 200, for a new or updated namespace to serve (bounded)."""
    status, body = None, None
    for _ in range(15):
        status, body = send()
        if status == 200:
            return body
        time.sleep(2)
    raise AssertionError(f"publish never succeeded: status={status!r} body={body!r}")


def _subscribe(ctx, dns: dict, key: str, channel: str):
    """Open the realtime WebSocket with the API key and subscribe it to ``channel``."""
    import websocket
    auth = {"host": dns["HTTP"], "x-api-key": key}
    header = base64.urlsafe_b64encode(json.dumps(auth).encode()).decode().rstrip("=")
    verify = ctx.http_verify
    if verify is False:
        sslopt = {"cert_reqs": ssl.CERT_NONE}
    elif isinstance(verify, str):
        sslopt = {"ca_certs": verify}
    else:
        sslopt = {}
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    last = None
    for wait_s in (1, 2, 4, 8, 8, 8, 8, 8):
        # the realtime endpoint of a just-created API may refuse connections for a while
        try:
            sock = websocket.create_connection(
                url, subprotocols=["aws-appsync-event-ws", f"header-{header}"],
                sslopt=sslopt, timeout=30,
            )
        except (OSError, websocket.WebSocketException) as exc:
            last = exc
            time.sleep(wait_s)
            continue
        sock.send(json.dumps({"type": "connection_init"}))
        ack = _next_message(sock, lambda m: m.get("type") in ("connection_ack", "connection_error"))
        codes = [e.get("errorType") for e in ack.get("errors", [])]
        if ack.get("type") == "connection_error" and codes == ["ResourceNotFoundException"]:
            # the realtime endpoint has not yet loaded the new API
            sock.close()
            last = ack
            time.sleep(wait_s)
            continue
        assert ack.get("type") == "connection_ack", f"connection_init answered {ack!r}"
        sub = str(uuid.uuid4())
        sock.send(json.dumps({"type": "subscribe", "id": sub, "channel": channel,
                              "authorization": auth}))
        reply = _next_message(sock, lambda m: m.get("id") == sub)
        assert reply.get("type") == "subscribe_success", f"subscribe answered {reply!r}"
        return sock
    raise AssertionError(f"the realtime endpoint refused every connection: {last!r}")


def _next_message(sock, wanted, budget_s: float = 30) -> dict:
    """The first message ``wanted`` accepts within ``budget_s`` seconds."""
    import websocket
    stop = time.monotonic() + budget_s
    types = []
    while time.monotonic() < stop:
        sock.settimeout(max(0.5, stop - time.monotonic()))
        try:
            msg = json.loads(sock.recv())
        except websocket.WebSocketTimeoutException:
            break
        if wanted(msg):
            return msg
        types.append(msg.get("type"))
    raise AssertionError(f"no wanted message within {budget_s}s; got types {types!r}")


def _collect(sock, window_s: float) -> list[dict]:
    """The decoded events the subscriber receives during ``window_s`` seconds."""
    import websocket
    events: list[dict] = []
    stop = time.monotonic() + window_s
    while time.monotonic() < stop:
        sock.settimeout(max(0.2, stop - time.monotonic()))
        try:
            msg = json.loads(sock.recv())
        except websocket.WebSocketTimeoutException:
            break
        if msg.get("type") == "data":
            payload = msg["event"]
            for one in payload if isinstance(payload, list) else [payload]:
                events.append(json.loads(one))
    return events


def _await_marks(sock, mark: str, budget_s: float, seen: list[dict]) -> list[dict]:
    """Collect into ``seen`` until an event marked ``mark`` arrives (bounded by ``budget_s``)."""
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        seen.extend(_collect(sock, 2))
        if any(e.get("auth") == mark for e in seen):
            return seen
    raise AssertionError(f"no {mark!r} event reached the subscriber; it received {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A namespace whose publish auth is IAM only refuses an API-key publish the API itself
    allows, and delivers only the SigV4-signed event to a subscriber; switching the namespace
    to API key admits and delivers the key's event.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    appsync = ctx.client("appsync")
    labels = {"sim2real": CHECK}
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-eviam-")[:50], tags=labels,
        eventConfig={
            "authProviders": _KEY_AUTH + _IAM_AUTH, "connectionAuthModes": _KEY_AUTH,
            "defaultPublishAuthModes": _KEY_AUTH, "defaultSubscribeAuthModes": _KEY_AUTH,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real iam key")["apiKey"]["id"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                            "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="locked", publishAuthModes=_IAM_AUTH,
                                     tags=labels)
    ctx.on_cleanup(_gone_ok(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="locked"),
        "NotFoundException"))

    http_host = api["dns"]["HTTP"]
    room = "/locked/room"
    _until_ok(lambda: _post_signed(ctx, http_host, room, [json.dumps({"auth": "warmup"})]))
    sock = _subscribe(ctx, api["dns"], key, room)
    ctx.on_cleanup(sock.close)

    seen: list[dict] = []
    latency = None
    for n in range(8):
        # a fresh subscription can miss events until it is live; resend the signed control
        sent = time.monotonic()
        signed = _until_ok(lambda: _post_signed(
            ctx, http_host, room, [json.dumps({"auth": "signed", "n": n})]))
        assert signed["failed"] == [] and [s["index"] for s in signed["successful"]] == [0], (
            f"the SigV4-signed publish was not accepted: {signed!r}"
        )
        seen.extend(_collect(sock, 3))
        if any(e.get("auth") == "signed" for e in seen):
            latency = time.monotonic() - sent
            break
    assert latency is not None, f"no SigV4-signed event reached the subscriber: {seen!r}"

    event = [json.dumps({"auth": "refused"})]
    for wait_s in (1, 2, 4, 8, 8, 8, 8, 8):
        # an endpoint that has not yet loaded the new API answers 404 to the key's request
        status, refused = _post_events(ctx, http_host, key, room, event)
        if status != 404:
            break
        time.sleep(wait_s)
    assert (status, refused) == (401, {"errors": [{"errorType": "UnauthorizedException"}]}), (
        f"an API-key publish to the IAM-only namespace answered status={status!r} body={refused!r}"
    )
    # absence is held for three times the control's measured delivery latency, at least 10 s
    seen.extend(_collect(sock, max(10.0, 3 * latency)))
    modes = appsync.get_channel_namespace(apiId=api_id, name="locked")["channelNamespace"]
    assert modes["publishAuthModes"] == _IAM_AUTH, (
        f"the namespace publish modes changed to {modes['publishAuthModes']!r}"
    )

    appsync.update_channel_namespace(apiId=api_id, name="locked", publishAuthModes=_KEY_AUTH)
    event = [json.dumps({"auth": "admitted"})]
    admitted = _until_ok(lambda: _post_events(ctx, http_host, key, room, event))
    assert admitted["failed"] == [] and [s["index"] for s in admitted["successful"]] == [0], (
        f"the API-key publish after switching the namespace answered {admitted!r}"
    )
    _await_marks(sock, "admitted", 60, seen)
    leaked = [e for e in seen if e.get("auth") == "refused"]
    assert leaked == [], f"the refused API-key event reached the subscriber: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
