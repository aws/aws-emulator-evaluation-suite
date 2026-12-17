"""request-authorizer-ignores-identity-validation-expression."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-authorizer-ignores-identity-validation-expression"
GROUP = "authorizer"
SERVICES = ["apigatewayv2"]

_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
# One function answers both as the authorizer (event type REQUEST) and as the route's backend.
_SOURCE = '''
import os

def handler(event, context):
    if event.get("type") == "REQUEST":
        token = (event.get("headers") or {}).get("authorization", "")
        return {"isAuthorized": token == os.environ["GATE_TOKEN"]}
    return {"statusCode": 200, "headers": {"content-type": "text/plain"},
            "body": "served " + event.get("routeKey", "")}
'''


def _teardown(undo, *not_found: str):
    """A cleanup calling ``undo()``; only the listed not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _drop_role(iam, role: str) -> None:
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, token: str) -> str:
    """Create the function, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip()},
                Timeout=10,
                MemorySize=128,
                Environment={"Variables": {"GATE_TOKEN": token}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _ssl(ctx):
    verify = ctx.http_verify
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    if verify:
        return ssl.create_default_context()
    return ssl._create_unverified_context()


def _get(ctx, url: str, headers: dict) -> tuple[int, str]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An HTTP API REQUEST authorizer stores IdentityValidationExpression but never applies it: a
    token the expression rejects is still served when the function allows it.

    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid-authorizers.html
    """
    v2 = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    token = ctx.unique_name("tok")  # never matches ^allow$
    fn = ctx.unique_name("sim2real-ivefn-")

    role = ctx.unique_name("sim2real-iverole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_POLICY)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn, token)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )

    api = v2.create_api(
        Name=ctx.unique_name("sim2real-iveapi-"), ProtocolType="HTTP", Tags={"sim2real": CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))

    lam.add_permission(
        FunctionName=fn,
        StatementId="apigw-invoke",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )

    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    auth = v2.create_authorizer(
        ApiId=api_id,
        Name="gate",
        AuthorizerType="REQUEST",
        AuthorizerUri=uri,
        IdentitySource=["$request.header.Authorization"],
        AuthorizerPayloadFormatVersion="2.0",
        EnableSimpleResponses=True,
        AuthorizerResultTtlInSeconds=0,
        IdentityValidationExpression="^allow$",
    )
    stored = v2.get_authorizer(ApiId=api_id, AuthorizerId=auth["AuthorizerId"])
    assert stored.get("IdentityValidationExpression") == "^allow$", (
        f"the authorizer did not keep the expression: {stored.get('IdentityValidationExpression')!r}"
    )

    integ = v2.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
        PayloadFormatVersion="2.0",
    )["IntegrationId"]
    v2.create_route(
        ApiId=api_id, RouteKey="GET /guarded", Target=f"integrations/{integ}",
        AuthorizationType="CUSTOM", AuthorizerId=auth["AuthorizerId"],
    )
    v2.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags={"sim2real": CHECK})
    url = ctx.stage_url(api["ApiEndpoint"], "$default") + "/guarded"

    # The stage and the function's invoke permission take a moment to serve.
    deadline = time.monotonic() + min(90.0, ctx.time_left() or 90.0)
    while True:
        status, body = _get(ctx, url, {"Authorization": token})
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (status, body) == (200, "served GET /guarded"), (
        f"a token outside ^allow$ that the function allows got {status} {body[:120]!r}"
    )

    denied = _get(ctx, url, {"Authorization": "allow"})
    assert denied[0] == 403, (
        f"a token matching ^allow$ that the function refuses got {denied[0]} {denied[1][:120]!r}"
    )
    absent = _get(ctx, url, {})
    assert absent[0] == 401, f"a request without the identity source got {absent[0]}"

    again = _get(ctx, url, {"Authorization": token})
    assert again == (200, "served GET /guarded"), f"the allowed token then got {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
