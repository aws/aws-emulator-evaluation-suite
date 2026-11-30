"""websocket-iam-connect-unsigned-upgrade-rejected."""

from __future__ import annotations

import io
import json
import ssl
import time
import zipfile
from urllib.parse import urlparse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-iam-connect-unsigned-upgrade-rejected"
GROUP = "websocket-authorization"
SERVICES = ["apigatewayv2"]

_TAG = {"sim2real": CHECK}
_STAGE = "live"
_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# Replies on the message route with the caller identity API Gateway put on the event.
_HANDLER = """
import json

def handler(event, context):
    rc = event.get("requestContext") or {}
    if rc.get("routeKey") == "$default":
        ident = rc.get("identity") or {}
        return {"statusCode": 200, "body": json.dumps({"userArn": ident.get("userArn")})}
    return {"statusCode": 200}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(2)


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60))


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, iam, lam, logs) -> str:
    """A Python function with its own execution role; returns its ARN."""
    role_name = ctx.unique_name("sim2real-wsiamneg-fn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_BASIC_EXEC)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_BASIC_EXEC),
            "NoSuchEntity",
        )
    )
    name = ctx.unique_name("sim2real-wsiamneg-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + _wait_budget(ctx, 90)
    attempt = 0
    while True:
        attempt += 1
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip()},
                Timeout=10,
                Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 * attempt, 8))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return arn


def _caller_role(ctx, iam, api_id: str) -> str:
    """A role this account may assume, allowed only to invoke the API's $connect route."""
    name = ctx.unique_name("sim2real-wsiamneg-caller-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "execute-api:Invoke",
                "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_STAGE}/$connect",
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="connect", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="connect"), "NoSuchEntity"
        )
    )
    return arn


def _assume(ctx, role_arn: str) -> dict:
    sts = ctx.client("sts")
    deadline = time.monotonic() + _wait_budget(ctx, 60)
    attempt = 0
    while True:
        attempt += 1
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName="ws-connect")
        except ClientError as exc:
            # A new role's trust policy propagates before it can be assumed.
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 * attempt, 8))


def _deploy(ctx, gw, api_id: str) -> None:
    gw.create_stage(ApiId=api_id, StageName=_STAGE, Tags=_TAG)
    dep = gw.create_deployment(ApiId=api_id, StageName=_STAGE)["DeploymentId"]
    deadline = time.monotonic() + _wait_budget(ctx, 60)
    while True:
        status = gw.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if status != "PENDING":
            break
        assert time.monotonic() < deadline, "the deployment stayed PENDING"
        time.sleep(2)
    assert status == "DEPLOYED", f"the deployment ended {status!r}, expected DEPLOYED"


def _sslopt(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _signed_headers(ctx, url: str, creds: dict) -> list[str]:
    """SigV4 headers for the upgrade GET, signed for execute-api with the session's keys."""
    parsed = urlparse(url)
    scheme = "https" if parsed.scheme == "wss" else "http"
    req = AWSRequest(
        method="GET",
        url=f"{scheme}://{parsed.netloc}{parsed.path}",
        headers={"Host": parsed.netloc},
    )
    SigV4Auth(
        Credentials(creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"]),
        "execute-api",
        ctx.region,
    ).add_auth(req)
    return [
        f"{k}: {req.headers[k]}" for k in ("X-Amz-Date", "X-Amz-Security-Token", "Authorization")
    ]


def _signed_connect(ctx, url: str, creds: dict):
    """The signed upgrade, retried while the caller's new policy and the stage settle."""
    import websocket

    deadline = time.monotonic() + _wait_budget(ctx, 90)
    attempt = 0
    while True:
        attempt += 1
        try:
            return websocket.create_connection(
                url, timeout=15, sslopt=_sslopt(ctx), header=_signed_headers(ctx, url, creds)
            )
        except (websocket.WebSocketException, OSError) as exc:
            if attempt >= 10 or time.monotonic() > deadline:
                raise AssertionError(f"the signed upgrade was never accepted: {exc!r}") from exc
            time.sleep(min(2 * attempt, 8))


def _refused_upgrade(ctx, url: str) -> tuple[int, str]:
    """(status, body) of an upgrade API Gateway refuses; an accepted upgrade fails the check."""
    import websocket

    try:
        ws = websocket.create_connection(url, timeout=15, sslopt=_sslopt(ctx))
    except websocket.WebSocketBadStatusException as exc:
        body = exc.resp_body.decode() if isinstance(exc.resp_body, bytes) else exc.resp_body
        return exc.status_code, body
    ws.close()
    raise AssertionError("an upgrade with no signature was accepted on the AWS_IAM $connect route")


@tags(
    "axis:rejection",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An upgrade with no SigV4 signature to a $connect route with AWS_IAM authorization is
    refused with 403 and no socket, while the same upgrade signed by an allowed role is served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-control-access-iam.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-route-keys-connect-disconnect.html
    """
    gw = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_arn = _function(ctx, iam, lam, logs)
    api = gw.create_api(
        Name=ctx.unique_name("sim2real-wsiamneg-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags=_TAG,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn,
        StatementId="apigw",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )
    integ = gw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )["IntegrationId"]
    gw.create_route(
        ApiId=api_id,
        RouteKey="$connect",
        AuthorizationType="AWS_IAM",
        Target=f"integrations/{integ}",
    )
    default = gw.create_route(
        ApiId=api_id,
        RouteKey="$default",
        Target=f"integrations/{integ}",
        RouteResponseSelectionExpression="$default",
    )["RouteId"]
    gw.create_route_response(ApiId=api_id, RouteId=default, RouteResponseKey="$default")

    caller_arn = _caller_role(ctx, iam, api_id)
    _deploy(ctx, gw, api_id)
    session = _assume(ctx, caller_arn)
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    # Positive control first: the signed upgrade proves the stage serves this route.
    ws = _signed_connect(ctx, url, session["Credentials"])
    try:
        ws.send(json.dumps({"action": "whoami"}))
        reply = json.loads(ws.recv())
    finally:
        ws.close()
    assert reply.get("userArn") == session["AssumedRoleUser"]["Arn"], (
        f"the signed connection's message did not carry the signing session: keys {sorted(reply)!r}"
    )

    status, body = _refused_upgrade(ctx, url)
    answer = json.loads(body)
    assert (status, answer.get("message")) == (403, "Missing Authentication Token"), (
        f"the unsigned upgrade was answered {status!r} with message {answer.get('message')!r}"
    )
    assert sorted(answer) == ["connectionId", "message", "requestId"], (
        f"the refusal body carried keys {sorted(answer)!r}"
    )

    # The identical upgrade, signed again, is still served: the refusal was the missing signature.
    again = _signed_connect(ctx, url, session["Credentials"])
    try:
        assert again.connected, "the signed upgrade after the refusal left no open socket"
    finally:
        again.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
