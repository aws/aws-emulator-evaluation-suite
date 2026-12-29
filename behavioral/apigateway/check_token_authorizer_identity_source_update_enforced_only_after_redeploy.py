"""token-authorizer-identity-source-update-enforced-only-after-redeploy."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-authorizer-identity-source-update-enforced-only-after-redeploy"
GROUP = "authorizer"
SERVICES = ["apigateway"]

# Allows whatever token reaches it, so only the identity-source gate in front of it can refuse.
_HANDLER = """
def handler(event, context):
    return {
        "principalId": "token-holder",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow",
                           "Resource": event["methodArn"]}],
        },
    }
"""

_REFUSED = (401, "UnauthorizedException", {"message": "Unauthorized"})
_OPENED = (200, None, {"vault": "open"})


def _gone_ok(undo, *missing):
    """Wrap a delete so it raises on every failure but the resource's own not-found codes."""

    def _do():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _do


def _rate_paced(fn, **kw):
    """``fn(**kw)``; a per-account rate refusal is waited out with backoff, at most 7 times."""
    nap = 2.0
    for _ in range(7):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException":
                raise
        time.sleep(nap)
        nap = min(nap * 2, 20.0)
    return fn(**kw)


def _reap_log_group(logs, name, budget_s=60.0):
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(2)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name, role_arn):
    """Create the authorizer function; a role made moments ago is refused until Lambda can assume it."""
    kw = dict(FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
              Code={"ZipFile": _zip(_HANDLER)}, Timeout=5, MemorySize=128,
              Tags={"sim2real": CHECK})
    nap = 2.0
    for _ in range(9):
        try:
            return lam.create_function(**kw)["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
        time.sleep(nap)
        nap = min(nap * 1.5, 10.0)
    return lam.create_function(**kw)["FunctionArn"]


def _call(ctx, url, headers):
    """(status, x-amzn-ErrorType, JSON body) of one GET; all None when no answer came back."""
    try:
        resp = requests.get(url, headers=headers, timeout=15, verify=ctx.http_verify)
    except requests.RequestException:
        return None, None, None
    try:
        body = resp.json()
    except ValueError:
        body = resp.text[:200]
    return resp.status_code, resp.headers.get("x-amzn-ErrorType"), body


def _await(ctx, url, headers, want, label):
    """GET until the answer is ``want``; a deployment and a new invoke grant reach the stage late."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 90.0))
    stop = time.monotonic() + cap
    while True:
        got = _call(ctx, url, headers)
        if got == want:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: wanted {want!r}, last answer {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An UpdateAuthorizer that moves a TOKEN authorizer's identity source to another header is
    stored at once, but the stage keeps refusing the new header with 401 and admitting the old one
    until CreateDeployment, after which the old header alone is refused and the new one admitted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-deploy-api.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ag = ctx.client("apigateway")

    role_name = ctx.unique_name("sim2real-tokauth-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    # The role carries no permissions: the function only returns a policy document.
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-tokauth-fn-")[:64]
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_gone_ok(lambda n=fn_name: lam.delete_function(FunctionName=n),
                            "ResourceNotFoundException"))
    arn_parts = re.fullmatch(
        rf"arn:([a-z-]+):lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn_name)}",
        fn_arn)
    assert arn_parts, f"CreateFunction returned an ARN of unexpected shape (length {len(fn_arn)})"
    partition = arn_parts.group(1)
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = _rate_paced(ag.create_rest_api, name=ctx.unique_name("sim2real-tokauth-api-"),
                         description="sim2real token authorizer redeploy",
                         endpointConfiguration={"types": ["REGIONAL"]},
                         tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda a=api_id: _rate_paced(ag.delete_rest_api, restApiId=a),
                            "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), (
        f"CreateRestApi returned an id of unexpected shape: {type(api_id).__name__}")

    auth_id = _rate_paced(
        ag.create_authorizer, restApiId=api_id, name="pass-header", type="TOKEN",
        authorizerUri=(f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/"
                       f"functions/{fn_arn}/invocations"),
        identitySource="method.request.header.X-Pass-A", authorizerResultTtlInSeconds=0)["id"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="apigateway-authorizer",
        Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/{auth_id}")

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    vault = _rate_paced(ag.create_resource, restApiId=api_id, parentId=root, pathPart="vault")["id"]
    _rate_paced(ag.put_method, restApiId=api_id, resourceId=vault, httpMethod="GET",
                authorizationType="CUSTOM", authorizerId=auth_id)
    _rate_paced(ag.put_integration, restApiId=api_id, resourceId=vault, httpMethod="GET",
                type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'})
    _rate_paced(ag.put_method_response, restApiId=api_id, resourceId=vault, httpMethod="GET",
                statusCode="200")
    _rate_paced(ag.put_integration_response, restApiId=api_id, resourceId=vault, httpMethod="GET",
                statusCode="200",
                responseTemplates={"application/json": json.dumps({"vault": "open"})})
    stage = "gate"
    _rate_paced(ag.create_deployment, restApiId=api_id, stageName=stage)
    url = f"{ctx.api_url(api_id, stage)}/vault"
    header_a = {"X-Pass-A": "token-one"}
    header_b = {"X-Pass-B": "token-one"}
    _await(ctx, url, header_a, _OPENED, "GET /vault with X-Pass-A once deployed")
    _await(ctx, url, header_b, _REFUSED, "GET /vault with only X-Pass-B once deployed")

    _rate_paced(ag.update_authorizer, restApiId=api_id, authorizerId=auth_id, patchOperations=[
        {"op": "replace", "path": "/identitySource", "value": "method.request.header.X-Pass-B"}])
    stored = ag.get_authorizer(restApiId=api_id, authorizerId=auth_id)["identitySource"]
    assert stored == "method.request.header.X-Pass-B", f"GetAuthorizer holds {stored!r}"

    # The deployed stage still carries the authorizer as it was when deployed.
    held = [(_call(ctx, url, header_b), _call(ctx, url, header_a)) for _ in range(3)]
    assert held == [(_REFUSED, _OPENED)] * 3, (
        f"before the redeploy (X-Pass-B only, X-Pass-A only) answered {held!r}")

    _rate_paced(ag.create_deployment, restApiId=api_id, stageName=stage)
    _await(ctx, url, header_b, _OPENED, "GET /vault with X-Pass-B after the redeploy")
    _await(ctx, url, header_a, _REFUSED, "GET /vault with only X-Pass-A after the redeploy")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
