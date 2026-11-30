"""request-template-context-authorizer-reads-the-lambda-authorizer-context."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-context-authorizer-reads-the-lambda-authorizer-context"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# Allows the caller and returns a context map holding a string, a number and a boolean.
_AUTHORIZER_SOURCE = '''
def handler(event, context):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    tier = headers.get("x-tier", "")
    return {
        "principalId": "caller-" + tier,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow",
                           "Resource": event["methodArn"]}],
        },
        "context": {"tier": tier, "code": 202 if tier == "gold" else 203,
                    "vip": tier == "gold"},
    }
'''

# The mock's status comes from the authorizer context. String length() answers only on a
# string, so a number or boolean that did not arrive as a string selects the fallback status.
_REQUEST_TEMPLATE = (
    "#set($auth = $context.authorizer)\n"
    '#if($auth.principalId == "caller-gold" && $auth.tier == "gold"'
    ' && $auth.code == "202" && $auth.code.length() == 3'
    ' && $auth.vip == "true" && $auth.vip.length() == 4)\n'
    '{"statusCode": 202}\n'
    '#elseif($auth.principalId == "caller-silver"'
    ' && $auth.code == "203" && $auth.code.length() == 3'
    ' && $auth.vip == "false" && $auth.vip.length() == 5)\n'
    '{"statusCode": 203}\n'
    "#else\n"
    '{"statusCode": 200}\n'
    "#end"
)
_STATUSES = {"200": "context-unmatched", "202": "gold-context", "203": "silver-context"}

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi, backing off while the account's fixed delete rate is spent."""
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    """A deployment package holding ``source`` as index.py."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the authorizer function, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_AUTHORIZER_SOURCE)}, Timeout=5, MemorySize=128,
                Description="sim2real request authorizer", Tags={"sim2real": "authorizer-context"},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url: str, headers: dict) -> tuple[int, str]:
    """GET ``url``; the status and body text, error statuses included."""
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A request template reads a Lambda authorizer's principalId and context map through
    $context.authorizer, numbers and booleans as strings, and its output reaches the mock.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-authz-ctx-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Description="sim2real authorizer role", Tags=[{"Key": "sim2real", "Value": "authz-ctx"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-authz-ctx-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-authz-ctx-"),
        description="sim2real authorizer context in request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "authorizer-context"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))
    lam.add_permission(
        FunctionName=fn_name, StatementId="apigateway-authorizer", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/*",
    )
    authorizer_id = ag.create_authorizer(
        restApiId=api_id, name="tier", type="REQUEST",
        authorizerUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations"),
        identitySource="method.request.header.x-tier", authorizerResultTtlInSeconds=0,
    )["id"]

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="tiered")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                  authorizationType="CUSTOM", authorizerId=authorizer_id)
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": _REQUEST_TEMPLATE})
    for code, label in _STATUSES.items():
        ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                    statusCode=code, selectionPattern="" if code == "200" else code,
                                    responseTemplates={"application/json": label})
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="authz", deploymentId=deployment_id,
                    tags={"sim2real": "authorizer-context"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="authz"),
                             "NotFoundException"))
    url = f"{ctx.api_url(api_id, 'authz')}/tiered"

    # The first calls can meet a stage or a permission that is not yet in effect.
    deadline = time.monotonic() + 150
    while True:
        got = _get(ctx, url, {"x-tier": "gold"})
        if got[0] in (200, 202, 203) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == (202, "gold-context"), f"the gold caller's context rendered {got!r}"

    got = _get(ctx, url, {"x-tier": "silver"})
    assert got == (203, "silver-context"), f"the silver caller's context rendered {got!r}"

    got = _get(ctx, url, {"x-tier": "bronze"})
    assert got == (200, "context-unmatched"), f"a context matching no branch rendered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
