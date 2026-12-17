"""response-template-context-authorizer-renders-token-authorizer-output."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-context-authorizer-renders-token-authorizer-output"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

STAGE = "auth"

# A TOKEN authorizer that allows every token and echoes it through principalId and context.
_FUNCTION_CODE = '''
def handler(event, context):
    token = event.get("authorizationToken", "")
    return {
        "principalId": "pid-" + token,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "execute-api:Invoke",
                           "Resource": event["methodArn"]}],
        },
        "context": {"label": token, "seven": 7, "flag": True},
    }
'''

_RESPONSE_TEMPLATE = (
    '{"pid": "$context.authorizer.principalId",'
    ' "label": "$context.authorizer.label",'
    ' "seven": "$context.authorizer.seven",'
    ' "flag": "$context.authorizer.flag",'
    ' "missing": "$context.authorizer.absentKey"}'
)

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})


def _retry_throttle(fn):
    """Call ``fn``; control-plane TooManyRequests answers are waited out, at most 8 attempts."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(16.0, 2.0 * (attempt + 1)))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _FUNCTION_CODE)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Create the authorizer function, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip_source()}, Timeout=10, MemorySize=128,
                Description="sim2real token authorizer", Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(10.0, 2.0 * (attempt + 1)))
    raise AssertionError("unreachable")


def _get(ctx, url: str, token: str):
    return requests.get(url, headers={"Authorization": token}, verify=ctx.http_verify, timeout=30)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An integration response template renders a TOKEN authorizer's principalId and context map
    through $context.authorizer, a number and a boolean as strings, an unknown key as empty.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-lambda-authorizer-output.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    apigw = ctx.client("apigateway")

    role_name = ctx.unique_name("sim2real-tokauth-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Description="sim2real token authorizer function role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-tokauth-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _make_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = _retry_throttle(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-tokauth-"),
        description="sim2real authorizer context in a response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_teardown(lambda: _retry_throttle(
        lambda: apigw.delete_rest_api(restApiId=api_id)), "NotFoundException"))

    lam.add_permission(
        FunctionName=fn_name, StatementId="invoke-from-own-api", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/*",
    )
    authorizer_id = _retry_throttle(lambda: apigw.create_authorizer(
        restApiId=api_id, name="token-gate", type="TOKEN",
        authorizerUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations"),
        identitySource="method.request.header.Authorization",
        authorizerResultTtlInSeconds=0,
    ))["id"]

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    me = _retry_throttle(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="me"))["id"]
    _retry_throttle(lambda: apigw.put_method(
        restApiId=api_id, resourceId=me, httpMethod="GET", authorizationType="CUSTOM",
        authorizerId=authorizer_id))
    _retry_throttle(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=me, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _retry_throttle(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=me, httpMethod="GET", statusCode="200"))
    _retry_throttle(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=me, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _RESPONSE_TEMPLATE}))
    deployment = _retry_throttle(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _retry_throttle(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE, deploymentId=deployment, tags={"sim2real": CHECK}))

    url = ctx.api_url(api_id, STAGE).rstrip("/") + "/me"
    alpha, beta = "a" + secrets.token_hex(5), "b" + secrets.token_hex(5)

    # The stage and the invoke permission take a moment to apply; poll until the call answers 200.
    deadline = time.monotonic() + 150
    while True:
        try:
            first = _get(ctx, url, alpha)
        except requests.ConnectionError:
            # The API's host name resolves shortly after the API is created.
            if time.monotonic() > deadline:
                raise
            time.sleep(2)
            continue
        if first.status_code == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert first.status_code == 200, (
        f"GET /me never answered 200; last answer {first.status_code!r}: {first.text[:300]!r}"
    )
    assert json.loads(first.text) == {
        "pid": f"pid-{alpha}", "label": alpha, "seven": "7", "flag": "true", "missing": "",
    }, f"expected the authorizer output for token {alpha!r} rendered as strings, got {first.text!r}"

    second = _get(ctx, url, beta)
    assert second.status_code == 200, (
        f"the second GET /me answered {second.status_code!r}: {second.text[:300]!r}"
    )
    assert json.loads(second.text) == {
        "pid": f"pid-{beta}", "label": beta, "seven": "7", "flag": "true", "missing": "",
    }, f"expected the second token {beta!r}'s own authorizer output, got {second.text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
