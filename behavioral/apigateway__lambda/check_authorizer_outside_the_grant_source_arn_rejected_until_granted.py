"""authorizer-outside-the-grant-source-arn-rejected-until-granted."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorizer-outside-the-grant-source-arn-rejected-until-granted"
GROUP = "authorizer"
SERVICES = ["apigateway", "lambda"]

_STAGE = "gate"
_HEADER = "x-gate-key"

_GUARD_SOURCE = '''
import os


def handler(event, context):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    allowed = headers.get("x-gate-key") == os.environ["GATE_KEY"]
    return {
        "principalId": "gate-caller",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke",
                           "Effect": "Allow" if allowed else "Deny",
                           "Resource": event["methodArn"]}],
        },
        "context": {"servedBy": context.function_name},
    }
'''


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _GUARD_SOURCE)
    return buf.getvalue()


def _new_function(lam, name, role_arn, key):
    """Create the guard function, retrying only while the fresh role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _package()}, Timeout=10,
                Environment={"Variables": {"GATE_KEY": key}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the new execution role never became assumable by Lambda")


def _mock_get(ag, api_id, resource_id, authorizer_id, label):
    """A GET behind ``authorizer_id`` whose mock answer names ``label`` and the authorizer's context."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="CUSTOM", authorizerId=authorizer_id)
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json":
                           '{"route": "%s", "servedBy": "$context.authorizer.servedBy"}' % label},
    )


def _get(ctx, url, key):
    return requests.get(url, headers={_HEADER: key}, verify=ctx.http_verify, timeout=30)


def _until_ok(ctx, url, key):
    """GET ``url`` until it answers 200: a grant or deployment takes a few seconds to apply."""
    resp = None
    for attempt in range(10):
        resp = _get(ctx, url, key)
        if resp.status_code == 200:
            return resp
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"{url} never answered 200: {resp.status_code!r} {resp.text[:200]!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A function's invoke grant scoped to one authorizer's ARN does not admit a second authorizer
    on the same function: its methods answer 500 AuthorizerConfigurationException until granted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/supported-gateway-response-types.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    key = secrets.token_hex(16)

    role = ctx.unique_name("sim2real-xsvc-gate-")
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
    managed = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=managed),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-gate-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _new_function(lam, fn, role_arn, key)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-gate-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    authorizers = {}
    for label in ("granted", "ungranted"):
        authorizers[label] = ag.create_authorizer(
            restApiId=api_id, name=f"gate-{label}", type="REQUEST", authorizerUri=uri,
            identitySource=f"method.request.header.{_HEADER}", authorizerResultTtlInSeconds=0,
        )["id"]
        resource = ag.create_resource(restApiId=api_id, parentId=root, pathPart=label)["id"]
        _mock_get(ag, api_id, resource, authorizers[label], label)

    def grant(label):
        lam.add_permission(
            FunctionName=fn, StatementId=f"authorizer-{label}", Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=(f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
                       f"/authorizers/{authorizers[label]}"),
        )

    grant("granted")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    control = _until_ok(ctx, f"{base}/granted", key).json()
    assert control == {"route": "granted", "servedBy": fn}, (
        f"the granted authorizer's method answered {control!r}"
    )

    refused = _get(ctx, f"{base}/ungranted", key)
    assert refused.status_code == 500, (
        f"the authorizer outside the grant answered {refused.status_code!r} {refused.text[:200]!r}"
    )
    assert refused.headers.get("x-amzn-ErrorType") == "AuthorizerConfigurationException", (
        f"the refusal's error type was {refused.headers.get('x-amzn-ErrorType')!r}"
    )
    assert refused.json() == {"message": None}, f"the refusal's body was {refused.text[:200]!r}"
    again = _get(ctx, f"{base}/granted", key).json()
    assert again == control, f"the granted method changed to {again!r} beside the refusal"

    statements = json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]
    sids = sorted(s["Sid"] for s in statements)
    assert sids == ["authorizer-granted"], f"the function's policy held statements {sids!r}"

    grant("ungranted")
    restored = _until_ok(ctx, f"{base}/ungranted", key).json()
    assert restored == {"route": "ungranted", "servedBy": fn}, (
        f"once granted, the second authorizer's method answered {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
