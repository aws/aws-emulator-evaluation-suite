"""token-authorizer-deny-skips-the-response-template-rejected."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-authorizer-deny-skips-the-response-template-rejected"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

STAGE = "gate"

DENIED = "User is not authorized to access this resource with an explicit deny in an identity-based policy"

# Denies a token that starts with "deny-" and allows any other, naming the token as principal.
_HANDLER = '''
def handler(event, context):
    token = event.get("authorizationToken", "")
    effect = "Deny" if token.startswith("deny-") else "Allow"
    return {
        "principalId": "who-" + token,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": effect, "Action": "execute-api:Invoke",
                           "Resource": event["methodArn"]}],
        },
        "context": {"verdict": effect},
    }
'''

_ASSUME_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _patient(fn):
    """Run ``fn``, backing off on control-plane TooManyRequests, at most 8 attempts."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(16.0, 2.0 * (attempt + 1)))
    raise AssertionError("unreachable")


def _undo(fn, *gone_codes: str):
    """A cleanup that runs ``fn``; it returns quietly only on the resource's not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drain_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find no such group; raise past the budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _package() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("gate.py", _HANDLER)
    return data.getvalue()


def _create_authorizer_function(lam, name: str, role_arn: str) -> str:
    """CreateFunction, repeated while Lambda cannot assume the just-created role yet."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="gate.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Description="sim2real deny-or-allow token authorizer", Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(10.0, 2.0 * (attempt + 1)))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TOKEN authorizer's Deny answers 403 with API Gateway's own explicit-deny body, so the
    MOCK integration's response template never renders; an allowed token on the same method does.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-lambda-authorizer-output.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    apigw = ctx.client("apigateway")

    role = ctx.unique_name("sim2real-denyauth-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_LAMBDA,
        Description="sim2real deny token authorizer role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    function = ctx.unique_name("sim2real-denyauth-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{function}"))
    function_arn = _create_authorizer_function(lam, function, role_arn)
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=function),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = _patient(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-denyauth-"),
        description="sim2real authorizer deny before the response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_undo(lambda: _patient(lambda: apigw.delete_rest_api(restApiId=api_id)),
                         "NotFoundException"))

    lam.add_permission(
        FunctionName=function, StatementId="own-api-authorizer", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/*",
    )
    authorizer = _patient(lambda: apigw.create_authorizer(
        restApiId=api_id, name="deny-or-allow", type="TOKEN",
        authorizerUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{function_arn}/invocations"),
        identitySource="method.request.header.Authorization",
        authorizerResultTtlInSeconds=0,
    ))["id"]

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    door = _patient(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="door"))["id"]
    _patient(lambda: apigw.put_method(
        restApiId=api_id, resourceId=door, httpMethod="GET", authorizationType="CUSTOM",
        authorizerId=authorizer))
    _patient(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=door, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _patient(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=door, httpMethod="GET", statusCode="200"))
    _patient(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=door, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            '{"who": "$context.authorizer.principalId", "verdict": "$context.authorizer.verdict"}'
        )}))
    deployment = _patient(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _patient(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE, deploymentId=deployment, tags={"sim2real": CHECK}))

    url = ctx.api_url(api_id, STAGE).rstrip("/") + "/door"
    allowed = "ok-" + secrets.token_hex(5)
    refused = "deny-" + secrets.token_hex(5)

    def knock(token: str):
        return requests.get(url, headers={"Authorization": token}, verify=ctx.http_verify,
                            timeout=30)

    # The stage and the invoke permission take a moment to apply; poll the allowed token to 200.
    deadline = time.monotonic() + 150
    while True:
        try:
            control = knock(allowed)
        except requests.ConnectionError:
            # Until the new API's name resolves, the stage is not reachable at all.
            if time.monotonic() > deadline:
                raise
            time.sleep(2)
            continue
        if control.status_code == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (control.status_code, json.loads(control.text)) == (
        200, {"who": f"who-{allowed}", "verdict": "Allow"}), (
        f"expected the allowed token to render the template, got {control.status_code!r}: "
        f"{control.text[:300]!r}"
    )

    denied = knock(refused)
    got = (denied.status_code, denied.headers.get("x-amzn-ErrorType", ""), json.loads(denied.text))
    assert got == (403, "AccessDeniedException", {"Message": DENIED}), (
        f"expected the denied token refused with 403 AccessDeniedException and the explicit-deny "
        f"body, got {got!r}"
    )
    assert refused not in denied.text, (
        f"the refusal leaked the response template's rendering: {denied.text!r}"
    )

    again = knock(allowed)
    assert (again.status_code, json.loads(again.text)) == (
        200, {"who": f"who-{allowed}", "verdict": "Allow"}), (
        f"after the refusal the allowed token must still render, got {again.status_code!r}: "
        f"{again.text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
