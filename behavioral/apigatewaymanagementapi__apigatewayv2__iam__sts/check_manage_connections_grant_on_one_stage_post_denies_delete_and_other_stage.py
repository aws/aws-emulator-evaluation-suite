"""manage-connections-grant-on-one-stage-post-denies-delete-and-other-stage."""
from __future__ import annotations

import json
import ssl
import time

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "manage-connections-grant-on-one-stage-post-denies-delete-and-other-stage"
GROUP = "websocket"
SERVICES = ["apigatewaymanagementapi", "apigatewayv2", "iam", "sts"]

_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
_GRANTED, _OTHER = "alpha", "beta"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("a call outside the role's ManageConnections grant succeeded")


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"cert_reqs": ssl.CERT_REQUIRED, "ca_certs": verify}
    return {"cert_reqs": ssl.CERT_REQUIRED}


def _join(ctx, url: str):
    """A socket on ``url`` and its connection id, which the MOCK route echoes back."""
    last = None
    for attempt in range(12):
        try:
            ws = websocket.create_connection(url, timeout=30, sslopt=_sslopt(ctx.http_verify))
            break
        except (websocket.WebSocketBadStatusException, OSError) as exc:
            last = exc
            time.sleep(min(2 + attempt, 8))
    else:
        raise AssertionError(f"the WebSocket handshake never succeeded: {last!r}")
    ws.send(json.dumps({"ask": "id"}))
    return ws, json.loads(ws.recv())["id"]


def _quiet_for(ws, seconds: float):
    """A frame that arrived within ``seconds``, else None."""
    ws.settimeout(seconds)
    try:
        return ws.recv()
    except websocket.WebSocketTimeoutException:
        return None


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A role allowed ManageConnections only on {api}/alpha/POST/@connections/* can post on alpha,
    is refused DeleteConnection there and posts on beta, and neither refusal reaches the socket.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-control-access-iam.html
    """
    v2 = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    api = v2.create_api(Name=ctx.unique_name("sim2real-behav-mcscope-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.ask", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    integ = v2.create_integration(ApiId=api_id, IntegrationType="MOCK",
                                  TemplateSelectionExpression="\\$default",
                                  RequestTemplates={"$default": '{"statusCode": 200}'})["IntegrationId"]
    v2.create_integration_response(
        ApiId=api_id, IntegrationId=integ, IntegrationResponseKey="$default",
        TemplateSelectionExpression="\\$default",
        ResponseTemplates={"$default": '{"id": "$context.connectionId"}'})
    route = v2.create_route(ApiId=api_id, RouteKey="$default", Target=f"integrations/{integ}",
                            RouteResponseSelectionExpression="$default")
    v2.create_route_response(ApiId=api_id, RouteId=route["RouteId"], RouteResponseKey="$default")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    for stage in (_GRANTED, _OTHER):
        v2.create_stage(ApiId=api_id, StageName=stage, DeploymentId=deployment, Tags=_TAGS)

    role_name = ctx.unique_name("sim2real-behav-mcscope-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "execute-api:ManageConnections",
        "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_GRANTED}/POST/@connections/*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="scoped", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="scoped"),
                             "NoSuchEntity"))

    granted_ws, granted_id = _join(ctx, ctx.stage_url(api["ApiEndpoint"], _GRANTED))
    ctx.on_cleanup(granted_ws.close)
    other_ws, other_id = _join(ctx, ctx.stage_url(api["ApiEndpoint"], _OTHER))
    ctx.on_cleanup(other_ws.close)

    def manager(stage: str, creds=None):
        url = ctx.stage_url(api["ApiEndpoint"], stage, management=True)
        return ctx.client("apigatewaymanagementapi", endpoint_url=url, creds=creds)

    # A new role is assumable, and its policy effective, only after IAM propagates.
    creds = None
    delay = 1.0
    for attempt in range(9):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="scoped")["Credentials"]
            creds = {"aws_access_key_id": got["AccessKeyId"],
                     "aws_secret_access_key": got["SecretAccessKey"],
                     "aws_session_token": got["SessionToken"]}
            manager(_GRANTED, creds).post_to_connection(ConnectionId=granted_id, Data=b"first")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 8.0)
    else:
        raise AssertionError("the scoped role never posted on its granted stage")
    granted_ws.settimeout(30)
    assert granted_ws.recv() == "first", "the granted post did not reach the alpha socket"
    caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    # AWS shows the account in the message with all but its last four digits masked.
    masked = "".join(["*" * 8, ctx.account[-4:]])

    def denied(stage: str, verb: str) -> str:
        return (f"User: {caller} is not authorized to perform: execute-api:ManageConnections on "
                f"resource: arn:aws:execute-api:{ctx.region}:{masked}:{api_id}/{stage}/{verb}/"
                f"@connections/{{connectionId}} because no identity-based policy allows the "
                f"execute-api:ManageConnections action")

    code, message = _refusal(lambda: manager(_GRANTED, creds).delete_connection(
        ConnectionId=granted_id))
    assert code == "AccessDeniedException", f"DeleteConnection outside the grant answered {code!r}"
    assert message == denied(_GRANTED, "DELETE"), f"DeleteConnection was refused with {message!r}"
    code, message = _refusal(lambda: manager(_OTHER, creds).post_to_connection(
        ConnectionId=other_id, Data=b"leak"))
    assert code == "AccessDeniedException", f"PostToConnection on beta answered {code!r}"
    assert message == denied(_OTHER, "POST"), f"PostToConnection on beta was refused with {message!r}"
    late = _quiet_for(other_ws, 10)
    assert late is None, f"the refused post still reached the beta socket: {late!r}"

    # Both sockets are still open: the unrestricted caller reaches each, and the role alpha again.
    manager(_OTHER).post_to_connection(ConnectionId=other_id, Data=b"control")
    other_ws.settimeout(30)
    assert other_ws.recv() == "control", "the beta socket did not receive the control post"
    manager(_GRANTED, creds).post_to_connection(ConnectionId=granted_id, Data=b"second")
    granted_ws.settimeout(30)
    assert granted_ws.recv() == "second", "the alpha socket closed after the refused delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
