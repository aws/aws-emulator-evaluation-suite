"""lambda-authorizer-running-past-ten-seconds-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-authorizer-running-past-ten-seconds-rejected"
GROUP = "lambda-authorizer"
SERVICES = ["appsync", "lambda"]

# A "slow-" token keeps the authorizer busy well past AppSync's 10 s wait, then grants it anyway
# and leaves a tag on the function so the check can see the grant really was produced.
_AUTHORIZER = """
import time
import boto3

def handler(event, context):
    token = event.get("authorizationToken") or ""
    if token.startswith("slow-"):
        time.sleep(20)
        boto3.client("lambda").tag_resource(
            Resource=context.invoked_function_arn, Tags={"granted-late": token[5:]})
    return {"isAuthorized": token.startswith(("slow-", "quick-")), "ttlOverride": 0}
"""

_SCHEMA = "type Query { greeting: String } schema { query: Query }"
_REQUEST = '{"version": "2018-05-29", "payload": "authorized-greeting"}'
_RESPONSE = "$util.toJson($context.result)"


def _gone(undo, *not_found):
    """Cleanup that calls ``undo``; only the listed not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _clear_log_group(logs, name, budget_s=120.0):
    """Delete ``name`` until three reads in a row miss it; raise if it keeps reappearing."""
    stop = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30))


def _until(ctx, probe, what, cap=120.0):
    """Return ``probe()``'s first truthy value; raise naming ``what`` and the last value."""
    stop = time.monotonic() + _budget(ctx, cap)
    seen = None
    while True:
        seen = probe()
        if seen:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} never held; last value {seen!r}")
        time.sleep(2)


def _archive(source):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return data.getvalue()


def _post(ctx, url, token):
    """Send the greeting query under ``token``; return (HTTP status, parsed body)."""
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(target, json={"query": "{ greeting }"}, timeout=60,
                         verify=ctx.http_verify,
                         headers={"Authorization": token, "Content-Type": "application/json",
                                  **extra})
    return resp.status_code, resp.json()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """AppSync stops waiting for a Lambda authorizer after its 10 s timeout and refuses the request
    as unauthorized, though the function later returns isAuthorized true; a quick grant passes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    gql = ctx.client("appsync")
    logs = ctx.client("logs")
    mark = {"sim2real": CHECK}

    fn = ctx.unique_name("sim2real-xsvc-slowauth-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    role = ctx.unique_name("sim2real-xsvc-slowauth-r-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="self-tag", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="self-tag"),
                         "NoSuchEntity"))

    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Handler="index.handler",
                                Role=role_arn, Code={"ZipFile": _archive(_AUTHORIZER)},
                                Timeout=30, Tags=mark)
            break
        except ClientError as exc:
            # A just-created role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = gql.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-slowauth-"), authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags=mark)["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="appsync-authorizer",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api["arn"])

    gql.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _until(ctx, lambda: (lambda s: s if s["status"] in ("SUCCESS", "FAILED") else None)(
        gql.get_schema_creation_status(apiId=api_id)), "schema creation finishing")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    gql.create_data_source(apiId=api_id, name="local", type="NONE")
    gql.create_resolver(apiId=api_id, typeName="Query", fieldName="greeting",
                        dataSourceName="local", requestMappingTemplate=_REQUEST,
                        responseMappingTemplate=_RESPONSE)
    url = api["uris"]["GRAPHQL"]

    def quick_ok():
        got = _post(ctx, url, f"quick-{uuid.uuid4().hex}")
        return got if got[0] == 200 else None

    # Retried only until AppSync may invoke the new function.
    before = _until(ctx, quick_ok, "a quickly granted token being served")
    assert before[1] == {"data": {"greeting": "authorized-greeting"}}, (
        f"a quickly granted token was answered {before!r}"
    )

    slow_id = uuid.uuid4().hex
    refused = _post(ctx, url, f"slow-{slow_id}")
    assert refused[0] == 401, f"an authorizer still running after 10 s gave HTTP {refused[0]}: {refused[1]!r}"
    errors = refused[1].get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"the refused request answered {refused[1]!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("UnauthorizedException",
                   "You are not authorized to make this call because the lambda invocation"
                   " timed out."), (
        f"the timed-out authorization was refused with {got!r}"
    )
    assert "data" not in refused[1] or refused[1]["data"] is None, (
        f"a refused request still resolved data: {refused[1]!r}"
    )

    def late_grant():
        current = lam.list_tags(Resource=fn_arn)["Tags"]
        return current if current.get("granted-late") == slow_id else None

    _until(ctx, late_grant, "the slow authorizer finishing and recording its grant", cap=90.0)

    after = _post(ctx, url, f"quick-{uuid.uuid4().hex}")
    assert after == (200, {"data": {"greeting": "authorized-greeting"}}), (
        f"after the timed-out request a quickly granted token was answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
