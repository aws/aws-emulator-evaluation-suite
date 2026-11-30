"""lambda-authorizer-empty-response-denies-request-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-authorizer-empty-response-denies-request-rejected"
GROUP = "lambda-authorizer"
SERVICES = ["appsync", "lambda"]

SCHEMA = """schema { query: Query }
type Visit { marker: String caller: String }
type Query { visit(marker: String!): Visit }
"""

RESOLVER_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'Invoke',
    payload: { marker: ctx.args.marker, caller: ctx.identity.resolverContext.caller },
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

# One function plays both parts. As the authorizer it tags itself with the token it saw and
# answers an empty object for an "empty-" token; as the resolver it tags itself with the marker.
FUNCTION_SOURCE = """import boto3

_lambda = boto3.client("lambda")


def handler(event, context):
    arn = context.invoked_function_arn
    if isinstance(event, dict) and "authorizationToken" in event:
        token = event["authorizationToken"]
        _lambda.tag_resource(Resource=arn, Tags={"authz-" + token: "seen"})
        if token.startswith("empty-"):
            return {}
        return {"isAuthorized": True, "resolverContext": {"caller": token}}
    _lambda.tag_resource(Resource=arn, Tags={"ran-" + event["marker"]: "yes"})
    return {"marker": event["marker"], "caller": event["caller"]}
"""


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _gone_ok(undo, *codes):
    """Cleanup calling ``undo``; anything but the named not-found codes raises."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _archive(source):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", source)
    return data.getvalue()


def _window(ctx, cap_s):
    return max(10.0, min(cap_s, _time_left(ctx) - 60.0))


def _new_role(ctx, iam, principal):
    name = ctx.unique_name("sim2real-xsvc-emp-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _ask(ctx, uri, token, marker):
    url, extra = ctx.endpoint_route(uri)
    query = 'query { visit(marker: "%s") { marker caller } }' % marker
    resp = requests.post(url, json={"query": query}, timeout=40, verify=ctx.http_verify,
                         headers={"Authorization": token, "Content-Type": "application/json",
                                  **extra})
    return resp.status_code, resp.json()


def _tag_keys(lam, fn_arn):
    return set(lam.list_tags(Resource=fn_arn).get("Tags", {}))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda authorizer that returns an empty object fails authorization: AppSync calls it,
    answers 401 UnauthorizedException and never runs the resolver; an allowing answer runs it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")

    exec_name, exec_role = _new_role(ctx, iam, "lambda.amazonaws.com")
    fn_name = ctx.unique_name("sim2real-xsvc-emp-fn-")[:64]
    # Granted before the function exists, so IAM propagates it alongside the new role.
    self_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    iam.put_role_policy(RoleName=exec_name, PolicyName="self-tag", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:TagResource", "Resource": self_arn}]}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=exec_name, PolicyName="self-tag"), "NoSuchEntity"))
    code_zip = _archive(FUNCTION_SOURCE)
    made_by = time.monotonic() + _window(ctx, 90.0)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=exec_role,
                Handler="gate.handler", Code={"ZipFile": code_zip}, Timeout=8,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if ("cannot be assumed" not in exc.response["Error"]["Message"]
                    or time.monotonic() > made_by or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 8))  # the execution role is not yet assumable
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    invoker_name, invoker = _new_role(ctx, iam, "appsync.amazonaws.com")
    iam.put_role_policy(RoleName=invoker_name, PolicyName="invoke", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=invoker_name, PolicyName="invoke"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-emp-api-"), authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id),
                            "NotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="appsync-authorizer",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api["arn"])

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    by = time.monotonic() + _window(ctx, 120.0)
    while True:
        st = appsync.get_schema_creation_status(apiId=api_id)
        if st["status"] in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < by, f"schema creation still {st!r}"
        time.sleep(2)
    assert st["status"] == "SUCCESS", f"schema creation ended {st!r}"

    ds = ctx.unique_name("sim2real_emp_ds_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=ds, type="AWS_LAMBDA", serviceRoleArn=invoker,
                               lambdaConfig={"lambdaFunctionArn": fn_arn})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="visit",
                            dataSourceName=ds, code=RESOLVER_CODE,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    uri = api["uris"]["GRAPHQL"]
    tail = ctx.unique_name("t").replace("-", "")

    # Positive control: an allowing authorizer answer runs the resolver. The new roles may need
    # a few attempts before IAM honours them.
    allow = f"allow-{tail}"
    warm = f"warm{tail}"
    ok_by = time.monotonic() + _window(ctx, 150.0)
    for attempt in range(10):
        status, body = _ask(ctx, uri, allow, warm)
        if status == 200 and not body.get("errors"):
            break
        assert time.monotonic() < ok_by and attempt < 9, (
            f"the allowed request never succeeded: HTTP {status} {body!r}")
        time.sleep(min(2 ** attempt, 20))
    assert body["data"]["visit"] == {"marker": warm, "caller": allow}, (
        f"the allowed request answered {body!r}")

    # The break: the authorizer answers {} for this token.
    empty = f"empty-{tail}"
    blocked = f"blocked{tail}"
    status, body = _ask(ctx, uri, empty, blocked)
    assert status == 401, f"an empty authorizer answer gave HTTP {status}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one error, got {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("UnauthorizedException", "You are not authorized to make this call."), (
        f"the denial carried {got!r}")
    assert "data" not in body, f"a denied request still returned data: {body!r}"

    # The authorizer did run for the empty token, and the resolver did not; the resolver call
    # is synchronous, so a run would have tagged the function before the 401 was returned.
    seen_by = time.monotonic() + _window(ctx, 60.0)
    while True:
        keys = _tag_keys(lam, fn_arn)
        if f"authz-{empty}" in keys and f"ran-{warm}" in keys:
            break
        assert time.monotonic() < seen_by, (
            f"the authorizer's record of the empty token never appeared; tags {sorted(keys)!r}")
        time.sleep(2)
    for _ in range(3):
        keys = _tag_keys(lam, fn_arn)
        assert f"ran-{blocked}" not in keys, (
            f"the resolver ran for a request the authorizer answered with {{}}: {sorted(keys)!r}")

    # Restore: the identical query with an allowing token now runs the resolver.
    # The data source role can still be converging in IAM, so this call retries the same way.
    back_by = time.monotonic() + _window(ctx, 150.0)
    for attempt in range(10):
        status, body = _ask(ctx, uri, allow, blocked)
        if status == 200 and not body.get("errors"):
            break
        assert time.monotonic() < back_by and attempt < 9, (
            f"the restored request: HTTP {status} {body!r}")
        time.sleep(min(2 ** attempt, 20))
    assert body["data"]["visit"] == {"marker": blocked, "caller": allow}, (
        f"the restored request answered {body!r}")
    ran_by = time.monotonic() + _window(ctx, 60.0)
    while f"ran-{blocked}" not in _tag_keys(lam, fn_arn):
        assert time.monotonic() < ran_by, "the restored request left no resolver record"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
