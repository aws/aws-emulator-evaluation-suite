"""resource-policy-and-lambda-authorizer-decide-together-per-cell."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-policy-and-lambda-authorizer-decide-together-per-cell"
GROUP = "authorization"
SERVICES = ["apigateway", "lambda"]

# The authorizer answers with the effect the caller names in x-verdict, for the called method.
_AUTHORIZER = """
def handler(event, context):
    verdict = (event.get("headers") or {}).get("x-verdict", "")
    effect = "Allow" if verdict == "allow" else "Deny"
    return {
        "principalId": "cell-caller",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": effect,
                           "Resource": event["methodArn"]}],
        },
    }
"""

_AUTHORIZER_DENY = (403, {"Message": "User is not authorized to access this resource with an explicit deny in an identity-based policy"})


def _teardown(undo, *not_found):
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return _run


def _drop_api(apigw, api_id):
    """DeleteRestApi admits one call per 30 s per account; a rate refusal is retried with backoff."""
    pause = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"REST API still present after 8 delete attempts (id length {len(api_id)})")


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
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


def _authorizer_function(ctx):
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-cellrole-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"),
                             "NoSuchEntity"))
    name = ctx.unique_name("sim2real-cellauth-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _AUTHORIZER)
    for attempt in range(15):  # a new role is assumable by Lambda only after IAM propagates it
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 14:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name, fn_arn


def _call(ctx, url, verdict):
    r = requests.get(url, headers={"x-verdict": verdict}, timeout=20, verify=ctx.http_verify)
    try:
        body = r.json()
    except ValueError:
        body = r.text
    return r.status_code, body


def _policy_deny_message(body, api_id):
    """The policy denial's Message with the resource ARN's account field left out of the compare."""
    head, _, arn = body.get("Message", "").partition("arn:aws:execute-api:")
    region, _, rest = arn.partition(":")
    rest = rest.partition(":")[2].replace(api_id, "<api>", 1)
    return head, region, rest


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A resource policy and a Lambda authorizer decide together: a request is served only when the
    authorizer allows it and the policy does not deny it, whether the policy allows the method or
    is silent about it; each refusing cell answers 403 with the denying layer's message.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-authorization-flow.html
    """
    fn_name, fn_arn = _authorizer_function(ctx)
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-cells-"),
                                   description="sim2real policy and authorizer cells",
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    arn = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
         "Resource": f"{arn}/*/GET/listed"},
        {"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke",
         "Resource": f"{arn}/*/GET/barred"},
    ]}
    apigw.update_rest_api(restApiId=api_id, patchOperations=[
        {"op": "replace", "path": "/policy", "value": json.dumps(policy)}])
    authorizer_id = apigw.create_authorizer(
        restApiId=api_id, name="cells", type="REQUEST", identitySource="method.request.header.x-verdict",
        authorizerUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations"),
        authorizerResultTtlInSeconds=0,
    )["id"]
    lam.add_permission(FunctionName=fn_name, StatementId="apigw-authorizer",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"{arn}/authorizers/{authorizer_id}")
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    for part in ("listed", "barred", "unlisted"):
        rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET",
                         authorizationType="CUSTOM", authorizerId=authorizer_id)
        apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                              requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                  statusCode="200")
        apigw.put_integration_response(
            restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
            responseTemplates={"application/json": json.dumps({"cell": part})})
    stage = "cells"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    base = ctx.api_url(api_id, stage)

    deadline = time.monotonic() + 180
    while True:
        first = _call(ctx, f"{base}/listed", "allow")
        if first == (200, {"cell": "listed"}):
            break
        assert time.monotonic() < deadline, f"the allow/allow cell never served; last {first!r}"
        time.sleep(2)

    unlisted = _call(ctx, f"{base}/unlisted", "allow")
    assert unlisted == (200, {"cell": "unlisted"}), (
        f"policy silent + authorizer allow answered {unlisted!r}, expected the integration"
    )
    for part in ("listed", "unlisted"):
        got = _call(ctx, f"{base}/{part}", "deny")
        assert got == _AUTHORIZER_DENY, (
            f"/{part} with an authorizer deny answered {got!r}, expected {_AUTHORIZER_DENY!r}"
        )
    for verdict in ("allow", "deny"):
        status, body = _call(ctx, f"{base}/barred", verdict)
        assert isinstance(body, dict), f"/barred ({verdict}) answered {status} {body!r}"
        got = (status, *_policy_deny_message(body, api_id))
        want = (403, "User: anonymous is not authorized to perform: execute-api:Invoke on resource: ",
                ctx.region, f"<api>/{stage}/GET/barred with an explicit deny in a resource-based policy")
        assert got == want, f"policy deny + authorizer {verdict} answered {got!r}, expected {want!r}"
    again = _call(ctx, f"{base}/listed", "allow")
    assert again == (200, {"cell": "listed"}), f"the allow/allow cell answered {again!r} at the end"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
