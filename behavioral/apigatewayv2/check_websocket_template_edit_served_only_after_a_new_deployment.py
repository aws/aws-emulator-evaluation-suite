"""websocket-template-edit-served-only-after-a-new-deployment."""
from __future__ import annotations

import json
import re
import ssl
import time

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-template-edit-served-only-after-a-new-deployment"
GROUP = "websocket-data-plane"
SERVICES = ["apigatewayv2"]

_STAGE = "revs"
_WARMING = (None, 403, 404, 410, 500, 502, 503)
# Id forms: an API id, the ids of its child resources and a WebSocket connection id.
_API_ID = r"[a-z0-9]{10}"
_CHILD_ID = r"[a-z0-9]{6,7}"
_SETTLED = 8


def _shape(value) -> str:
    """The length and character classes of ``value``, so a message never carries the id itself."""
    if not isinstance(value, str):
        return f"a {type(value).__name__}"
    classes = {"a-z" if c.islower() else "A-Z" if c.isupper() else "0-9" if c.isdigit() else c
               for c in value}
    return f"{len(value)} chars of {sorted(classes)}"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it matches ``pattern`` in full; a mismatch fails naming only its shape."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not match {pattern}: it is {_shape(value)}"
    )
    return value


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


def _ssl_options(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _signed_upgrade_headers(ctx, url: str) -> list[str]:
    """SigV4 headers for the upgrade GET on ``url``, signed for execute-api."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    scheme, sep, rest = url.partition("://")
    request = AWSRequest(method="GET", url=f"{'https' if scheme == 'wss' else 'http'}{sep}{rest}")
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    return [f"{k}: {v}" for k, v in request.headers.items() if k.lower() != "host"]


def _open(ctx, url: str):
    """A signed connection to the stage; retried while the new stage is still coming up."""
    import websocket

    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60.0)))
    delay = 1.0
    while True:
        status = None
        try:
            return websocket.create_connection(
                url, header=_signed_upgrade_headers(ctx, url),
                sslopt=_ssl_options(ctx.http_verify), timeout=15,
            )
        except websocket.WebSocketBadStatusException as exc:
            status = exc.status_code
        except (OSError, websocket.WebSocketException):
            status = None
        if status not in _WARMING or time.monotonic() > deadline:
            raise AssertionError(f"the signed upgrade to the stage answered status {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _rev(sock, route: str) -> str:
    sock.send(json.dumps({"action": route}))
    raw = sock.recv()
    try:
        reply = json.loads(raw)
    except ValueError as exc:
        raise AssertionError(f"the {route} reply frame is not JSON: {raw!r}") from exc
    assert reply.get("route") == route, f"a {route} frame was answered by {reply!r}"
    return reply.get("rev")


def _template(route: str, rev: str) -> dict:
    return {"$default": json.dumps({"route": route, "rev": rev})}


def _poll_rev(ctx, sock, route: str, want: str) -> float:
    """Seconds until ``route`` answers revision ``want`` on _SETTLED frames in a row.

    A new deployment reaches a stage's frames gradually, so one answer is not convergence.
    """
    start = time.monotonic()
    left = ctx.time_left()
    deadline = start + (120.0 if left is None else max(5.0, min(120.0, left - 90.0)))
    seen = []
    while True:
        seen.append(_rev(sock, route))
        if seen[-_SETTLED:] == [want] * _SETTLED:
            return time.monotonic() - start
        assert time.monotonic() < deadline and len(seen) < 90, (
            f"{route} never settled on revision {want!r}; it answered {seen!r}"
        )
        time.sleep(1.0)


def _deploy(agw, api_id: str) -> None:
    dep_id = _shaped(
        agw.create_deployment(ApiId=api_id, StageName=_STAGE)["DeploymentId"], _CHILD_ID,
        "the deployment id",
    )
    deadline = time.monotonic() + 90.0
    while True:
        status = agw.get_deployment(ApiId=api_id, DeploymentId=dep_id)["DeploymentStatus"]
        if status != "PENDING":
            break
        assert time.monotonic() < deadline, "the deployment stayed PENDING for 90 s"
        time.sleep(2)
    assert status == "DEPLOYED", f"the deployment ended {status!r}"


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stored integration response template edit is not served by a WebSocket stage until a new
    deployment reaches it, while a twin route whose edit was deployed settles on that edit.
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-wsrev-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags={"sim2real": CHECK},
    )
    api_id = _shaped(api["ApiId"], _API_ID, "the API id")
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    # $connect carries only the authorization: no integration runs at the handshake.
    agw.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM")
    responses = {}
    for route in ("alpha", "beta"):
        integ = _shaped(agw.create_integration(
            ApiId=api_id, IntegrationType="MOCK",
            RequestTemplates={"$default": '{"statusCode": 200}'},
            TemplateSelectionExpression="\\$default",
        )["IntegrationId"], _CHILD_ID, f"the {route} integration id")
        resp = _shaped(agw.create_integration_response(
            ApiId=api_id, IntegrationId=integ, IntegrationResponseKey="$default",
            TemplateSelectionExpression="\\$default", ResponseTemplates=_template(route, "1"),
        )["IntegrationResponseId"], _CHILD_ID, f"the {route} integration response id")
        responses[route] = (integ, resp)
        route_id = _shaped(agw.create_route(
            ApiId=api_id, RouteKey=route, Target=f"integrations/{integ}",
            RouteResponseSelectionExpression="$default",
        )["RouteId"], _CHILD_ID, f"the {route} route id")
        agw.create_route_response(ApiId=api_id, RouteId=route_id, RouteResponseKey="$default")
    assert responses["alpha"][0] != responses["beta"][0], "the two routes got one integration id"
    agw.create_stage(ApiId=api_id, StageName=_STAGE, Tags={"sim2real": CHECK})
    _deploy(agw, api_id)
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    sock = _open(ctx, url)
    ctx.on_cleanup(sock.close)
    start = (_rev(sock, "alpha"), _rev(sock, "beta"))
    assert start == ("1", "1"), f"the first deployment served revisions {start!r}"

    def edit(route: str, rev: str) -> None:
        integ, resp = responses[route]
        agw.update_integration_response(
            ApiId=api_id, IntegrationId=integ, IntegrationResponseId=resp,
            ResponseTemplates=_template(route, rev),
        )

    edit("beta", "2")
    _deploy(agw, api_id)
    latency = _poll_rev(ctx, sock, "beta", "2")

    edit("alpha", "2")
    integ, resp = responses["alpha"]
    stored = agw.get_integration_response(
        ApiId=api_id, IntegrationId=integ, IntegrationResponseId=resp
    )["ResponseTemplates"]
    assert stored == _template("alpha", "2"), f"the alpha edit reads back as {stored!r}"
    window = max(10.0, 3 * latency)
    held = []
    # fixed-wait: absence held over a window sized from the twin route's measured latency.
    end = time.monotonic() + window
    while time.monotonic() < end:
        held.append(_rev(sock, "alpha"))
        time.sleep(1.0)
    assert set(held) == {"1"}, (
        f"over {window:.0f} s without a deployment alpha answered revisions {held!r}"
    )

    _deploy(agw, api_id)
    _poll_rev(ctx, sock, "alpha", "2")
    sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
