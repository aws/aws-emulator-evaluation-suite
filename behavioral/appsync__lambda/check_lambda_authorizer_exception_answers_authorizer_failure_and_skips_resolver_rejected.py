"""lambda-authorizer-exception-answers-authorizer-failure-and-skips-resolver-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-authorizer-exception-answers-authorizer-failure-and-skips-resolver-rejected"
GROUP = "lambda-authorization"
SERVICES = ["appsync", "lambda"]

SCHEMA = """
type Query {
  echo(note: String!): String
}
schema { query: Query }
"""

# One function plays both parts. Called as the authorizer it raises for any token starting with
# "explode-" and allows the rest; called as the field's data source it logs the note it resolved.
_FN = '''
def handler(event, context):
    if "authorizationToken" in event:
        token = event["authorizationToken"]
        if token.startswith("explode-"):
            raise RuntimeError("authorizer blew up on " + token)
        return {"isAuthorized": True, "ttlOverride": 0}
    note = (event.get("arguments") or {}).get("note")
    print("field-resolved " + str(note))
    return "resolved:" + str(note)
'''

_INVOKE = """
export function request(ctx) {
  return { operation: 'Invoke', payload: { arguments: ctx.args } };
}
export function response(ctx) {
  return ctx.result;
}
"""


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 45.0))


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 90.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("dual.py", source)
    return buf.getvalue()


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _new_role(ctx, iam, principal: str, label: str, statement: dict) -> str:
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    return arn


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ask(ctx, url: str, token: str, note: str):
    payload = {"query": "query Echo($n: String!) { echo(note: $n) }", "variables": {"n": note}}
    req = urllib.request.Request(
        ctx.endpoint_url(url), data=json.dumps(payload).encode(), method="POST",
        headers={"content-type": "application/json", "authorization": token})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _lines(logs, group: str, needle: str) -> list[str]:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{needle}"')
        return [e["message"] for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda authorizer that raises is invoked with the caller's token and the request is
    refused with 500 AuthorizerFailureException carrying the exception message; no resolver runs.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-authboom-")[:64]
    group = f"/aws/lambda/{fn}"
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    exec_arn = _new_role(ctx, iam, "lambda.amazonaws.com", "authboomfn", {
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents"],
        "Resource": [log_arn, f"{log_arn}:*"]})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=exec_arn, Handler="dual.handler",
                Code={"ZipFile": _package(_FN)}, Timeout=8, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # a brand-new execution role is refused until Lambda can assume it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    ds_role_arn = _new_role(ctx, iam, "appsync.amazonaws.com", "authboomds", {
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-authboom-"), authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id),
                            "NotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="appsync-authorizer",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api["arn"])
    ctx.on_cleanup(_gone_ok(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="appsync-authorizer"),
        "ResourceNotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    schema_wait = time.monotonic() + _bounded(ctx, 60.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > schema_wait:
            break
        time.sleep(1)
    assert status["status"] == "SUCCESS", f"the schema did not build: {status!r}"
    source = "dualfn_" + uuid.uuid4().hex[:10]
    appsync.create_data_source(apiId=api_id, name=source, type="AWS_LAMBDA",
                               serviceRoleArn=ds_role_arn,
                               lambdaConfig={"lambdaFunctionArn": fn_arn})
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                            "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="echo", kind="UNIT",
                            dataSourceName=source, code=_INVOKE,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    ctx.on_cleanup(_gone_ok(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="echo"),
        "NotFoundException"))

    url = api["uris"]["GRAPHQL"]
    run_id = uuid.uuid4().hex[:12]

    # Allowed requests first, until both the invoke grant and the data source role serve.
    warm = None
    ready_by = time.monotonic() + _bounded(ctx, 150.0)
    for attempt in range(12):
        warm = _ask(ctx, url, f"pass-{run_id}", f"warm-{run_id}")
        if warm[0] == 200 and (warm[1].get("data") or {}).get("echo") == f"resolved:warm-{run_id}":
            break
        if time.monotonic() > ready_by:
            break
        time.sleep(min(2 ** attempt, 8))
    assert warm and warm[0] == 200 and warm[1]["data"]["echo"] == f"resolved:warm-{run_id}", (
        f"an allowed request never resolved through the function: {warm!r}")

    boom_token = f"explode-{run_id}"
    boom_note = f"refused-{run_id}"
    status_code, body = _ask(ctx, url, boom_token, boom_note)
    assert status_code == 500, (
        f"a raising authorizer must refuse the request with 500; got {status_code!r} {body!r}")
    assert body == {"errors": [{"errorType": "AuthorizerFailureException",
                                "message": f"authorizer blew up on {boom_token}"}]}, (
        f"the refusal body was {body!r}")

    after_note = f"after-{run_id}"
    status_code, after = _ask(ctx, url, f"pass-{run_id}", after_note)
    assert status_code == 200 and after.get("data") == {"echo": f"resolved:{after_note}"}, (
        f"an allowed request after the refusal did not resolve: {status_code!r} {after!r}")

    # The function's log is the side channel: wait until it holds both the authorizer's failure
    # for the raising token and the resolver line of the later allowed request.
    seen_boom: list[str] = []
    seen_after: list[str] = []
    log_by = time.monotonic() + _bounded(ctx, 120.0)
    while time.monotonic() < log_by and not (seen_boom and seen_after):
        seen_boom = _lines(logs, group, f"authorizer blew up on {boom_token}")
        seen_after = _lines(logs, group, f"field-resolved {after_note}")
        time.sleep(2)
    assert seen_boom, "the function's log never showed the authorizer raising for the token"
    assert seen_after, "the function's log never showed the allowed request being resolved"
    resolved_refused = _lines(logs, group, f"field-resolved {boom_note}")
    assert resolved_refused == [], (
        f"the resolver ran for the request whose authorizer raised: {resolved_refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
