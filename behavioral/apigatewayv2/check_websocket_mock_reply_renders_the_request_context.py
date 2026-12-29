"""websocket-mock-reply-renders-the-request-context."""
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

CHECK = "websocket-mock-reply-renders-the-request-context"
GROUP = "websocket-data-plane"
SERVICES = ["apigatewayv2"]

_STAGE = "ctx"
_CONTEXT_TEMPLATE = (
    '{"route": "$context.routeKey", "stage": "$context.stage", "api": "$context.apiId", '
    '"event": "$context.eventType", "conn": "$context.connectionId", '
    '"request": "$context.requestId"}'
)
# Statuses a stage that is still coming up answers to an upgrade, or no answer at all.
_WARMING = (None, 403, 404, 410, 500, 502, 503)
# Id forms: an API id, its child resources, and a WebSocket connection id and request id.
_API_ID = r"[a-z0-9]{10}"
_CHILD_ID = r"[a-z0-9]{6,7}"
_CONNECTION_ID = r"[A-Za-z0-9_-]{14,22}={1,2}"
_REQUEST_ID = r"[A-Za-z0-9_+/-]{15}="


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


def _ask(sock) -> dict:
    sock.send(json.dumps({"action": "whoami"}))
    raw = sock.recv()
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise AssertionError(f"the reply frame is not JSON: {raw!r}") from exc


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


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket MOCK response template renders $context per frame: the route key, stage, API id
    and MESSAGE event, one connection id for every frame of a socket, a new one per socket, and a
    distinct request id per frame.
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-wsctx-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags={"sim2real": CHECK},
    )
    api_id = _shaped(api["ApiId"], _API_ID, "the API id")
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    # $connect carries only the authorization: no integration runs at the handshake.
    agw.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM")

    reply_integ = _shaped(agw.create_integration(
        ApiId=api_id, IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"], _CHILD_ID, "the integration id")
    agw.create_integration_response(
        ApiId=api_id, IntegrationId=reply_integ, IntegrationResponseKey="$default",
        TemplateSelectionExpression="\\$default",
        ResponseTemplates={"$default": _CONTEXT_TEMPLATE},
    )
    route_id = _shaped(agw.create_route(
        ApiId=api_id, RouteKey="whoami", Target=f"integrations/{reply_integ}",
        RouteResponseSelectionExpression="$default",
    )["RouteId"], _CHILD_ID, "the route id")
    agw.create_route_response(ApiId=api_id, RouteId=route_id, RouteResponseKey="$default")

    agw.create_stage(ApiId=api_id, StageName=_STAGE, Tags={"sim2real": CHECK})
    _deploy(agw, api_id)
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    first = _open(ctx, url)
    ctx.on_cleanup(first.close)
    one, two = _ask(first), _ask(first)
    first.close()
    second = _open(ctx, url)
    ctx.on_cleanup(second.close)
    three = _ask(second)
    second.close()

    for reply in (one, two, three):
        got = (reply.get("route"), reply.get("stage"), reply.get("api"), reply.get("event"))
        assert got == ("whoami", _STAGE, api_id, "MESSAGE"), (
            f"a frame's rendered route, stage, API and event were {got!r}"
        )
    conns = [_shaped(r.get("conn"), _CONNECTION_ID, "a rendered connection id")
             for r in (one, two, three)]
    assert conns[0] == conns[1], "two frames on one socket rendered different connection ids"
    assert conns[2] != conns[0], "a second socket rendered the first socket's connection id"
    requests = [_shaped(r.get("request"), _REQUEST_ID, "a rendered request id")
                for r in (one, two, three)]
    assert len(set(requests)) == 3, (
        f"the three frames rendered {len(set(requests))} distinct request ids, expected 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
