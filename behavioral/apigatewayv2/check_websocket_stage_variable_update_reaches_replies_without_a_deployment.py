"""websocket-stage-variable-update-reaches-replies-without-a-deployment."""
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

CHECK = "websocket-stage-variable-update-reaches-replies-without-a-deployment"
GROUP = "websocket-data-plane"
SERVICES = ["apigatewayv2"]

_STAGE = "tones"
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


def _tone(sock) -> str:
    sock.send(json.dumps({"action": "tone"}))
    raw = sock.recv()
    try:
        return json.loads(raw)["tone"]
    except (ValueError, KeyError, TypeError) as exc:
        raise AssertionError(f"the reply frame carries no tone: {raw!r}") from exc


def _deployment_ids(agw, api_id: str) -> set[str]:
    ids, token = set(), None
    while True:
        page = agw.get_deployments(ApiId=api_id, **({"NextToken": token} if token else {}))
        ids |= {d["DeploymentId"] for d in page.get("Items", [])}
        token = page.get("NextToken")
        if not token:
            return ids


def _deploy(agw, api_id: str) -> str:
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
    return dep_id


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage variable updated on a deployed WebSocket stage reaches the MOCK reply template on a
    live socket and on a new one, with no new deployment and the stage still on its deployment.
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-wsvar-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags={"sim2real": CHECK},
    )
    api_id = _shaped(api["ApiId"], _API_ID, "the API id")
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    # $connect carries only the authorization: no integration runs at the handshake.
    agw.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM")
    integ = _shaped(agw.create_integration(
        ApiId=api_id, IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"], _CHILD_ID, "the integration id")
    agw.create_integration_response(
        ApiId=api_id, IntegrationId=integ, IntegrationResponseKey="$default",
        TemplateSelectionExpression="\\$default",
        ResponseTemplates={"$default": '{"tone": "$stageVariables.tone"}'},
    )
    route_id = _shaped(agw.create_route(
        ApiId=api_id, RouteKey="tone", Target=f"integrations/{integ}",
        RouteResponseSelectionExpression="$default",
    )["RouteId"], _CHILD_ID, "the route id")
    agw.create_route_response(ApiId=api_id, RouteId=route_id, RouteResponseKey="$default")
    agw.create_stage(
        ApiId=api_id, StageName=_STAGE, StageVariables={"tone": "amber"},
        Tags={"sim2real": CHECK},
    )
    created = _deploy(agw, api_id)
    deployed = _shaped(
        agw.get_stage(ApiId=api_id, StageName=_STAGE).get("DeploymentId"), _CHILD_ID,
        "the stage's deployment id",
    )
    assert deployed == created, "the stage does not name the deployment just created for it"
    before = _deployment_ids(agw, api_id)
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    live = _open(ctx, url)
    ctx.on_cleanup(live.close)
    first = _tone(live)
    assert first == "amber", f"the deployed stage rendered tone {first!r}, expected 'amber'"

    agw.update_stage(ApiId=api_id, StageName=_STAGE, StageVariables={"tone": "cobalt"})
    seen = []
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60.0)))
    while True:
        seen.append(_tone(live))
        # A stage change reaches a stage's frames gradually: wait for a run of new answers.
        if seen[-_SETTLED:] == ["cobalt"] * _SETTLED or time.monotonic() > deadline:
            break
        if len(seen) >= 90:
            break
        time.sleep(1.0)
    assert seen[-_SETTLED:] == ["cobalt"] * _SETTLED, (
        f"the live socket never settled on the new value; it saw {seen!r}"
    )
    assert set(seen) <= {"amber", "cobalt"}, f"the live socket rendered other values: {seen!r}"
    live.close()

    fresh = _open(ctx, url)
    ctx.on_cleanup(fresh.close)
    later = _tone(fresh)
    fresh.close()
    assert later == "cobalt", f"a new socket rendered tone {later!r}, expected 'cobalt'"

    stage = agw.get_stage(ApiId=api_id, StageName=_STAGE)
    assert stage["StageVariables"] == {"tone": "cobalt"}, (
        f"the stage reads back variables {stage['StageVariables']!r}"
    )
    assert stage["DeploymentId"] == deployed, "the variable update moved the stage's deployment"
    after = _deployment_ids(agw, api_id)
    assert after == before and created in after, (
        f"the variable update changed the API's deployments from {len(before)} to {len(after)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
