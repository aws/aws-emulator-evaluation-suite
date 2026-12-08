"""request-authorizer-request-context-names-the-called-method."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-authorizer-request-context-names-the-called-method"
GROUP = "authorizer"
SERVICES = ["apigateway", "lambda"]

_STAGE = "probe"
_SECRET_HEADER = "x-probe-secret"
_DOCUMENTED_KEYS = {
    "path", "accountId", "resourceId", "stage", "requestId",
    "identity", "resourcePath", "httpMethod", "apiId",
}

_AUTHORIZER_SOURCE = '''
import json
import os


def handler(event, context):
    rc = event.get("requestContext") or {}
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    effect = "Allow" if headers.get("x-probe-secret") == os.environ["EXPECTED"] else "Deny"
    return {
        "principalId": "probe-caller",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": effect,
                           "Resource": event["methodArn"]}],
        },
        "context": {
            "rcKeys": ",".join(sorted(rc)),
            "rcJson": json.dumps({k: v for k, v in rc.items() if isinstance(v, str)}),
            "eventType": str(event.get("type")),
        },
    }
'''

_RESPONSE_TEMPLATE = (
    '{"keys": "$context.authorizer.rcKeys", '
    '"seen": $context.authorizer.rcJson, '
    '"type": "$context.authorizer.eventType", '
    '"gatewayRequestId": "$context.requestId"}'
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name, role_arn, env):
    """Create the function, retrying only while the fresh role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip(_AUTHORIZER_SOURCE)},
                Timeout=10, Environment={"Variables": env},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the new execution role never became assumable by Lambda")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A REQUEST authorizer's requestContext carries every documented key, naming the API, stage,
    resource and verb of the method called; extra keys are allowed, as API Gateway may add them.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-lambda-authorizer-input.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    secret = secrets.token_hex(16)

    role = ctx.unique_name("sim2real-xsvc-rcauth-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=basic),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-rcauth-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn, {"EXPECTED": secret})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-rcauth-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    items = ag.create_resource(restApiId=api_id, parentId=root, pathPart="items")["id"]
    item = ag.create_resource(restApiId=api_id, parentId=items, pathPart="{itemId}")["id"]

    auth_id = ag.create_authorizer(
        restApiId=api_id, name="probe-request-authorizer", type="REQUEST",
        authorizerUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations"),
        identitySource=f"method.request.header.{_SECRET_HEADER}",
        authorizerResultTtlInSeconds=0,
    )["id"]
    lam.add_permission(
        FunctionName=fn, StatementId="gateway-authorizer", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/{auth_id}",
    )

    ag.put_method(restApiId=api_id, resourceId=item, httpMethod="GET",
                  authorizationType="CUSTOM", authorizerId=auth_id)
    ag.put_integration(restApiId=api_id, resourceId=item, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=item, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=item, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": _RESPONSE_TEMPLATE})
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    url = f"{ctx.api_url(api_id, _STAGE)}/items/42"
    resp = None
    for attempt in range(10):
        # A new deployment and invoke grant can take a few seconds to reach the stage.
        resp = requests.get(url, headers={_SECRET_HEADER: secret}, verify=ctx.http_verify,
                            timeout=30)
        if resp.status_code == 200:
            break
        time.sleep(min(2 ** attempt, 10))
    assert resp is not None and resp.status_code == 200, (
        f"the authorized GET never succeeded: {resp.status_code!r} {resp.text[:200]!r}"
    )
    body = resp.json()

    assert body["type"] == "REQUEST", f"the authorizer saw event type {body['type']!r}"
    keys = set(body["keys"].split(","))
    missing = _DOCUMENTED_KEYS - keys
    assert not missing, f"requestContext lacked documented keys {sorted(missing)!r}; had {sorted(keys)!r}"
    seen = body["seen"]
    expected = {
        "apiId": api_id,
        "accountId": ctx.account,
        "stage": _STAGE,
        "resourceId": item,
        "resourcePath": "/items/{itemId}",
        "httpMethod": "GET",
    }
    got = {k: seen.get(k) for k in expected}
    assert got == expected, f"requestContext named {got!r}, expected the called method {expected!r}"
    assert seen.get("requestId") == body["gatewayRequestId"], (
        f"the authorizer's requestId {seen.get('requestId')!r} is not the request's own "
        f"{body['gatewayRequestId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
