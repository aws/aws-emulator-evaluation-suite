"""request-authorizer-event-carries-request-headers-query-and-stage-variables."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-authorizer-event-carries-request-headers-query-and-stage-variables"
GROUP = "lambda-authorizer"
SERVICES = ["apigateway", "lambda"]

_HANDLER = """
import json


def handler(event, context):
    seen = {k: event.get(k) for k in ("type", "methodArn", "resource", "path", "httpMethod",
                                      "headers", "queryStringParameters", "pathParameters",
                                      "stageVariables")}
    statement = {"Effect": "Allow", "Action": "execute-api:Invoke",
                 "Resource": event["methodArn"]}
    return {"principalId": json.dumps(seen, sort_keys=True),
            "policyDocument": {"Version": "2012-10-17", "Statement": [statement]}}
"""

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _throttled(call, **kw):
    """Run an API Gateway control call, backing off only on its per-account rate limit."""
    for attempt in range(8):
        try:
            return call(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(10.0, 0.5 * 2 ** attempt))
    raise AssertionError("unreachable: the last attempt re-raises")


def _gone_ok(undo, *not_found):
    """A teardown that treats only ``not_found`` codes as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _reap_log_group(logs, name, budget_s=150.0):
    """Delete ``name`` until three reads in a row miss it; a late log flush can recreate it."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while True:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name),
                     "ResourceNotFoundException")()
        else:
            misses += 1
            if misses == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} still present after {budget_s}s")
        time.sleep(5)


def _function(ctx, tag):
    """A python3.13 function under a logs-only role it owns; teardowns run function first."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-xsvc-fnrole-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
                               Tags=[{"Key": "sim2real", "Value": tag}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}))
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.py", _HANDLER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": tag})["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(10.0, 1.5 * 2 ** attempt))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A REQUEST authorizer function receives the request's headers, query string parameters,
    stage variables and a methodArn naming the API and method, and its principal comes back.
    """
    ag, lam = ctx.client("apigateway"), ctx.client("lambda")
    fn_name, fn_arn = _function(ctx, CHECK)

    api_id = _throttled(ag.create_rest_api, name=ctx.unique_name("sim2real-xsvc-api-"),
                        endpointConfiguration={"types": ["REGIONAL"]},
                        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda: _throttled(ag.delete_rest_api, restApiId=api_id),
                            "NotFoundException"))
    authorizer = _throttled(
        ag.create_authorizer, restApiId=api_id, name="request-echo", type="REQUEST",
        authorizerUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                      f"{fn_arn}/invocations",
        identitySource="method.request.header.X-Trace", authorizerResultTtlInSeconds=0)["id"]
    lam.add_permission(FunctionName=fn_name, StatementId="rest-api-authorizer",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
                                 f"/authorizers/{authorizer}")

    trace = ctx.unique_name("trace-")
    result = None
    for attempt in range(8):
        result = _throttled(ag.test_invoke_authorizer, restApiId=api_id, authorizerId=authorizer,
                            headers={"X-Trace": trace, "X-Tenant": "example-corp"},
                            pathWithQueryString="/orders/42?color=blue&size=small",
                            stageVariables={"tier": "gold"})
        if result["clientStatus"] == 0:
            break
        # A fresh invoke grant can take a few seconds before API Gateway may use it.
        time.sleep(min(10.0, 1.5 * 2 ** attempt))
    assert result["clientStatus"] == 0, (
        f"the authorizer should allow, clientStatus {result['clientStatus']!r}")
    seen = json.loads(result["principalId"])
    assert seen["type"] == "REQUEST", f"event type was {seen['type']!r}"
    assert seen["headers"] == {"X-Trace": trace, "X-Tenant": "example-corp"}, (
        f"the request headers should reach the authorizer as sent, got {seen['headers']!r}")
    assert seen["queryStringParameters"] == {"color": "blue", "size": "small"}, (
        f"queryStringParameters were {seen['queryStringParameters']!r}")
    assert seen["stageVariables"] == {"tier": "gold"}, (
        f"stageVariables were {seen['stageVariables']!r}")
    assert (seen["httpMethod"], seen["path"]) == ("GET", "/orders/42"), (
        f"method and path were {(seen['httpMethod'], seen['path'])!r}")
    # A test invocation matches no resource, so it binds no path parameters.
    assert (seen["resource"], seen["pathParameters"]) == ("/", {}), (
        f"resource and pathParameters were {(seen['resource'], seen['pathParameters'])!r}")
    expected_arn = (f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
                    f"/ESTestInvoke-stage/GET/")
    assert seen["methodArn"] == expected_arn, (
        f"methodArn should name this API's test stage and method, got shape "
        f"{seen['methodArn'].split(':')[-1].split('/')[1:]!r}")
    policy = json.loads(result["policy"])
    assert policy["Statement"][0]["Resource"] == seen["methodArn"], (
        f"the returned policy should come back as the function wrote it, got {policy!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
