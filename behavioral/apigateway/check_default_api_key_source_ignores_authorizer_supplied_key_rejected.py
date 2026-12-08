"""default-api-key-source-ignores-authorizer-supplied-key-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-api-key-source-ignores-authorizer-supplied-key-rejected"
GROUP = "api-keys"
SERVICES = ["apigateway"]

# Bounds a new stage and its usage-plan key association becoming effective on the edge.
_KEY_LIVE_WAIT_S = 240.0
# Bounds a role created moments earlier becoming assumable by Lambda.
_ROLE_READY_WAIT_S = 90.0

_AUTHORIZER_SOURCE = """\
import os


def handler(event, context):
    return {
        "principalId": "metered-caller",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow",
                           "Resource": event["methodArn"]}],
        },
        "usageIdentifierKey": os.environ["METER_KEY"],
    }
"""

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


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


def _throttled(fn, *, attempts: int = 8):
    """Call ``fn``, backing off on TooManyRequestsException up to ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2 ** attempt))
    raise AssertionError("unreachable")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("authorizer.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, env: dict) -> str:
    """Create the authorizer function, retrying only while its new role is not yet assumable."""
    deadline = time.monotonic() + _ROLE_READY_WAIT_S
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="authorizer.handler", Code={"ZipFile": _zip(_AUTHORIZER_SOURCE)},
                Timeout=5, MemorySize=128, Environment={"Variables": env},
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or attempt == 9 or time.monotonic() > deadline):
                raise
            time.sleep(min(10.0, 2.0 + 2.0 * attempt))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _delete_plan(ag, plan_id: str, api_stage: str) -> None:
    """Detach the plan's API stage, which DeleteUsagePlan requires, then delete the plan."""
    ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": api_stage}])
    ag.delete_usage_plan(usagePlanId=plan_id)


def _converged(ctx, url: str, headers: dict, want: int) -> requests.Response:
    """The first answer carrying status ``want`` for ``url``, within the key-live bound."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(_KEY_LIVE_WAIT_S, (left - 45.0) if left else _KEY_LIVE_WAIT_S)
    while True:
        resp = requests.get(url, headers=headers, verify=ctx.http_verify, timeout=15)
        if resp.status_code == want:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url!r} with headers {sorted(headers)!r} never answered {want}; last "
                f"status {resp.status_code} body {resp.text[:200]!r}"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A REST API created without apiKeySource reports HEADER and meters only the X-API-Key header:
    a key that only the Lambda authorizer returns is refused 403, and the same call with the header
    is admitted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-key-source.html
    """
    ag = ctx.client("apigateway")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    role_name = ctx.unique_name("sim2real-hdr-authz-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    key_value = ctx.unique_name("sim2real-hdr-meter-").replace("-", "").ljust(30, "k")
    fn_name = ctx.unique_name("sim2real-hdr-authz-")
    fn_arn = _create_function(lam, fn_name, role_arn, {"METER_KEY": key_value})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))

    key_id = ag.create_api_key(name=ctx.unique_name("sim2real-hdr-key-"), enabled=True,
                               value=key_value, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))

    api = _throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-hdr-src-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(_teardown(
        lambda: _throttled(lambda: ag.delete_rest_api(restApiId=api_id)), "NotFoundException"))
    assert api.get("apiKeySource") == "HEADER", (
        f"CreateRestApi without apiKeySource reported {api.get('apiKeySource')!r}, expected HEADER"
    )
    stored = ag.get_rest_api(restApiId=api_id)
    assert stored.get("apiKeySource") == "HEADER", (
        f"GetRestApi reports apiKeySource {stored.get('apiKeySource')!r} for an API created "
        f"without one, expected HEADER"
    )

    authorizer_id = ag.create_authorizer(
        restApiId=api_id, name="meter", type="TOKEN",
        authorizerUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations"),
        identitySource="method.request.header.Authorization",
        authorizerResultTtlInSeconds=0)["id"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="apigateway-authorizer", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/"
                  f"{authorizer_id}")

    res_id = ag.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                pathPart="metered")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                  authorizationType="CUSTOM", authorizerId=authorizer_id, apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"metered": "yes"}'})
    _throttled(lambda: ag.create_deployment(restApiId=api_id, stageName="meter"))

    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("sim2real-hdr-plan-"),
        apiStages=[{"apiId": api_id, "stage": "meter"}], tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_plan(ag, plan_id, f"{api_id}:meter"),
                             "NotFoundException"))
    ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")

    url = f"{ctx.api_url(api_id, 'meter')}/metered"
    admitted = _converged(ctx, url, {"Authorization": "allow", "x-api-key": key_value}, 200)
    assert admitted.json() == {"metered": "yes"}, (
        f"the call carrying the key in X-API-Key returned {admitted.text[:200]!r}"
    )

    refused = _converged(ctx, url, {"Authorization": "allow"}, 403)
    assert refused.json() == {"message": "Forbidden"}, (
        f"the call whose key only the authorizer supplied returned 403 with "
        f"{refused.text[:200]!r}, expected the Forbidden message"
    )
    assert refused.headers.get("x-amzn-ErrorType") == "ForbiddenException", (
        f"expected x-amzn-ErrorType 'ForbiddenException', got "
        f"{refused.headers.get('x-amzn-ErrorType')!r}"
    )

    again = _converged(ctx, url, {"Authorization": "allow", "x-api-key": key_value}, 200)
    assert again.json() == {"metered": "yes"}, (
        f"restoring the X-API-Key header on the refused call returned {again.text[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
