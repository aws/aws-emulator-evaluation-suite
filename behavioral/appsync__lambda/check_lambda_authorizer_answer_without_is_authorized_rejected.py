"""lambda-authorizer-answer-without-is-authorized-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-authorizer-answer-without-is-authorized-rejected"
GROUP = "lambda-authorizer"
SERVICES = ["appsync", "lambda"]

_AUTHORIZER = '''
def handler(event, context):
    token = event.get("authorizationToken", "")
    ctx = {"caller": token}
    if token.startswith("granted-"):
        return {"isAuthorized": True, "resolverContext": ctx}
    if token.startswith("silent-"):
        return {"resolverContext": ctx}
    return {"isAuthorized": False}
'''

_SCHEMA = "type Query { caller: String }\nschema { query: Query }\n"
_REQUEST = '{"version": "2018-05-29", "payload": {}}'
_RESPONSE = "$util.toJson($ctx.identity.resolverContext.caller)"


def _gone(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _clear_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _left(ctx) -> float:
    """Seconds the runner still allows; a generous default outside a runner's budget."""
    left = ctx.time_left()
    return 600.0 if left is None else left


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new execution role is not yet assumable."""
    deadline = time.monotonic() + max(20.0, min(90.0, _left(ctx) - 120))
    attempt = 0
    while True:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="main.handler",
                Role=role_arn, Code={"ZipFile": _package(_AUTHORIZER)}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            attempt += 1
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or attempt >= 10 or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 8))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ask(ctx, url: str, token: str):
    """POST the caller query with ``token`` as the Authorization header; (status, body)."""
    req = urllib.request.Request(
        ctx.endpoint_url(url), method="POST",
        data=json.dumps({"query": "query { caller }"}).encode(),
        headers={"Content-Type": "application/json", "Authorization": token},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _until_served(ctx, url: str, token: str):
    """Query until the granted token is served (permission and schema propagation), bounded."""
    deadline = time.monotonic() + max(20.0, min(120.0, _left(ctx) - 90))
    status, body = None, None
    while time.monotonic() < deadline:
        status, body = _ask(ctx, url, token)
        if status == 200 and (body.get("data") or {}).get("caller") == token:
            return status, body
        time.sleep(2)
    raise AssertionError(f"the granted token was never served: status={status!r} body={body!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda authorizer answer that omits isAuthorized denies the request with 401, though the
    same answer with isAuthorized true is served and its resolverContext reaches the resolver.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    appsync = ctx.client("appsync")

    role = ctx.unique_name("sim2real-xsvc-authz-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-authz-")[:64]
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-authz-"), authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    lam.add_permission(
        FunctionName=fn, StatementId="appsync-authorizer", Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com", SourceArn=api["arn"],
    )

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + max(20.0, min(120.0, _left(ctx) - 150))
    state = appsync.get_schema_creation_status(apiId=api_id)
    while state["status"] not in ("SUCCESS", "ACTIVE", "FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        state = appsync.get_schema_creation_status(apiId=api_id)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="echo", type="NONE")
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="caller", dataSourceName="echo",
        requestMappingTemplate=_REQUEST, responseMappingTemplate=_RESPONSE,
    )

    url = api["uris"]["GRAPHQL"]
    granted = f"granted-{ctx.unique_name('t')[-10:]}"
    status, body = _until_served(ctx, url, granted)
    assert body == {"data": {"caller": granted}}, f"the granted token answered {body!r}"

    silent = f"silent-{ctx.unique_name('t')[-10:]}"
    status, body = _ask(ctx, url, silent)
    assert status == 401, f"an answer without isAuthorized got status {status!r}: {body!r}"
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error, got {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("UnauthorizedException", "You are not authorized to make this call."), (
        f"the denial carried {got!r}"
    )
    assert "data" not in body or body["data"] is None, (
        f"the resolver answered for a denied caller: {body!r}"
    )

    again = f"granted-{ctx.unique_name('t')[-10:]}"
    status, body = _ask(ctx, url, again)
    assert (status, body) == (200, {"data": {"caller": again}}), (
        f"a granted token after the denial answered status={status!r} body={body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
