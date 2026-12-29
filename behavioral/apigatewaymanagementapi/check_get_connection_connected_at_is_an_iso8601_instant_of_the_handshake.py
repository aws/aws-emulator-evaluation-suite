"""get-connection-connected-at-is-an-iso8601-instant-of-the-handshake."""
from __future__ import annotations

import json
import re
import ssl
import time
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-connection-connected-at-is-an-iso8601-instant-of-the-handshake"
GROUP = "connection-metadata"
SERVICES = ["apigatewaymanagementapi"]

_TAG = {"sim2real": "agwmgmt-connected-at-format"}
# ISO 8601 date-time with a UTC designator or offset, as the model's date-time format states.
_ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")
# Slack for the runner's clock against AWS's; the bound is a window, never a speed.
_SKEW = timedelta(seconds=120)
# Idle time between the handshake and the next client frame, and the least separation graded
# between the two instants on AWS's own clock.
_IDLE = timedelta(seconds=12)
_APART = timedelta(seconds=5)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _open(ctx, url: str):
    """Open the client socket, retrying only while the new stage is still coming up."""
    last = None
    for _ in range(10):
        try:
            return websocket.create_connection(url, timeout=20, sslopt=_sslopt(ctx.http_verify))
        except websocket.WebSocketBadStatusException as exc:
            if exc.status_code not in (403, 404, 500, 502, 503, 504):
                raise
            last = f"handshake status {exc.status_code}"
        except (OSError, websocket.WebSocketException) as exc:
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(2)
    raise AssertionError(f"the stage never accepted a WebSocket handshake; last answer: {last}")


def _echo_stage(ctx, apigw) -> dict:
    """A WebSocket API whose $default route answers each message with the caller's connection id."""
    api = apigw.create_api(
        Name=ctx.unique_name("sim2real-cfmt-"), ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action", Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda a=api["ApiId"]: apigw.delete_api(ApiId=a), "NotFoundException"))
    api_id = api["ApiId"]
    integ = apigw.create_integration(
        ApiId=api_id, IntegrationType="MOCK", TemplateSelectionExpression="\\$default",
        RequestTemplates={"$default": '{"statusCode": 200}'},
    )
    apigw.create_integration_response(
        ApiId=api_id, IntegrationId=integ["IntegrationId"], IntegrationResponseKey="$default",
        TemplateSelectionExpression="\\$default",
        ResponseTemplates={"$default": '{"cid": "$context.connectionId"}'},
    )
    route = apigw.create_route(
        ApiId=api_id, RouteKey="$default", Target=f"integrations/{integ['IntegrationId']}",
        RouteResponseSelectionExpression="$default",
    )
    apigw.create_route_response(ApiId=api_id, RouteId=route["RouteId"], RouteResponseKey="$default")
    apigw.create_stage(ApiId=api_id, StageName="live")
    apigw.create_deployment(ApiId=api_id, StageName="live")
    return api


def _raw_get_connection(mgmt, cid: str) -> tuple[dict, dict]:
    """GetConnection's parsed answer and the JSON body exactly as it came over the wire."""
    bodies: list = []

    def keep(http_response, **_):
        bodies.append(http_response.content)

    mgmt.meta.events.register("after-call.apigatewaymanagementapi.GetConnection", keep)
    try:
        parsed = mgmt.get_connection(ConnectionId=cid)
    finally:
        mgmt.meta.events.unregister("after-call.apigatewaymanagementapi.GetConnection", keep)
    assert len(bodies) == 1, f"expected one GetConnection answer on the wire, captured {len(bodies)}"
    return parsed, json.loads(bodies[0])



def _idle_past(ctx, mgmt, cid: str, mark: datetime) -> None:
    """Read the connection until AWS's own clock, in GetConnection's Date header, is _IDLE past
    ``mark``: the connection idles that long on the clock that stamps it."""
    deadline = time.monotonic() + min(60.0, ctx.time_left() or 60.0)
    while True:
        served = parsedate_to_datetime(
            mgmt.get_connection(ConnectionId=cid)["ResponseMetadata"]["HTTPHeaders"]["date"]
        )
        if served - mark >= _IDLE:
            return
        assert time.monotonic() < deadline, (
            f"AWS's clock read {served.isoformat()}, not {_IDLE.seconds} s past {mark.isoformat()}"
        )
        time.sleep(2)

@tags("axis:happy-path", "cap:c4", "cap:c6", "concern:data-plane", "concern:representation", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetConnection sends connectedAt as an ISO 8601 date-time string naming the instant the
    WebSocket handshake completed: later client traffic leaves it unchanged and lands after it.
    """
    apigw = ctx.client("apigatewayv2")
    api = _echo_stage(ctx, apigw)
    url = ctx.stage_url(api["ApiEndpoint"], "live")
    mgmt = ctx.client("apigatewaymanagementapi",
                      endpoint_url=ctx.stage_url(api["ApiEndpoint"], "live", management=True))

    before = datetime.now().astimezone()
    ws = _open(ctx, url)
    ctx.on_cleanup(ws.close)
    after = datetime.now().astimezone()
    ws.send(json.dumps({"action": "whoami"}))
    reply = ws.recv()
    cid = json.loads(reply.decode() if isinstance(reply, bytes) else reply)["cid"]
    assert re.fullmatch(r"[A-Za-z0-9_=+/-]{8,128}", cid), f"connection id has an unexpected shape: {cid!r}"

    parsed, body = _raw_get_connection(mgmt, cid)
    raw = body.get("connectedAt")
    assert isinstance(raw, str), f"connectedAt on the wire is {type(raw).__name__}: {raw!r}"
    assert _ISO.fullmatch(raw), f"connectedAt is not an ISO 8601 date-time: {raw!r}"
    instant = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    assert before - _SKEW <= instant <= after + _SKEW, (
        f"connectedAt {raw!r} lies outside the handshake window [{before.isoformat()}, {after.isoformat()}]"
    )
    assert parsed["ConnectedAt"] == instant, (
        f"the SDK read ConnectedAt as {parsed['ConnectedAt']!r}, the wire said {raw!r}"
    )

    _idle_past(ctx, mgmt, cid, instant)
    ws.send(json.dumps({"action": "again"}))
    ws.recv()
    _, later = _raw_get_connection(mgmt, cid)
    assert later.get("connectedAt") == raw, (
        f"connectedAt moved from {raw!r} to {later.get('connectedAt')!r} after more client traffic"
    )
    raw_active = later.get("lastActiveAt")
    assert isinstance(raw_active, str) and _ISO.fullmatch(raw_active), (
        f"lastActiveAt beside it is not an ISO 8601 date-time: {raw_active!r}"
    )
    active = datetime.fromisoformat(raw_active.replace("Z", "+00:00"))
    assert active - instant >= _APART, (
        f"connectedAt {raw!r} is not the handshake: the frame sent {_IDLE.seconds} s later is at {raw_active!r}"
    )
    ws.close()

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
