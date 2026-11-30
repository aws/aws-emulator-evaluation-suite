"""lambda-authorizer-token-is-raw-authorization-header-bearer-prefixed-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-authorizer-token-is-raw-authorization-header-bearer-prefixed-rejected"
GROUP = "authorization"
SERVICES = ["appsync", "lambda"]

SCHEMA = """schema { query: Query }
type Seen {
    token: String
    apiId: String
    accountId: String
    queryString: String
    operationName: String
    variables: String
}
type Query { seen(tag: String): Seen }
"""

# Returns the authorizer's resolverContext as the field value.
RESOLVER_JS = """export function request(ctx) { return { payload: null }; }
export function response(ctx) { return ctx.identity.resolverContext; }
"""

# Authorizes only the exact tokens it was configured with, and hands back what it was given.
AUTHORIZER = """import json
import os


def handler(event, context):
    token = event.get("authorizationToken")
    if token not in json.loads(os.environ["ACCEPTED_TOKENS"]):
        return {"isAuthorized": False}
    rc = event.get("requestContext") or {}
    return {
        "isAuthorized": True,
        "ttlOverride": 0,
        "resolverContext": {
            "token": token,
            "apiId": str(rc.get("apiId")),
            "accountId": str(rc.get("accountId")),
            "queryString": str(rc.get("queryString")),
            "operationName": str(rc.get("operationName")),
            "variables": json.dumps(rc.get("variables"), sort_keys=True),
        },
    }
"""

QUERY = "query Probe($tag: String) { seen(tag: $tag) { token apiId accountId queryString operationName variables } }"
REFUSAL = [("UnauthorizedException", "You are not authorized to make this call.")]


def _tag_map():
    return {"sim2real": CHECK[:250]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what, cap_s=180.0):
    """Poll ``read`` until ``done`` holds, within the check's remaining time."""
    deadline = time.monotonic() + min(cap_s, max(10.0, (ctx.time_left() or cap_s) - 30.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last observation {last!r}")
        time.sleep(2.0)


def _execution_role(ctx):
    """A Lambda execution role with no permissions at all: the authorizer calls nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-authz-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK[:250]}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _authorizer(ctx, role_arn, accepted):
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", AUTHORIZER)
    name = ctx.unique_name("sim2real-xsvc-authz-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=f"/aws/lambda/{name}"),
                             "ResourceNotFoundException"))

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=5,
                Environment={"Variables": {"ACCEPTED_TOKENS": json.dumps(accepted)}},
                Tags=_tag_map())
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    made = _wait_for(ctx, create, lambda r: r is not None, "the authorizer function creation", 90.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s == "Active", "the authorizer reaching Active")
    return name, made["FunctionArn"]


def _post(url, verify, headers, body):
    """POST a GraphQL body; return (HTTP status, parsed JSON)."""
    resp = requests.post(url, json=body, headers=headers, verify=verify, timeout=30)
    return resp.status_code, (resp.json() if resp.content else {})


def _errors(body):
    return [(e.get("errorType"), e.get("message")) for e in (body.get("errors") or [])]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda authorizer gets the Authorization header verbatim, Bearer scheme included, as
    authorizationToken beside the request's API, account, query, operation and variables; a
    scheme cased differently from what it accepts is refused with 401 UnauthorizedException.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    token = f"tok {ctx.unique_name('k')} =/+ end"
    prefixed = f"Bearer {token}"
    fn_name, fn_arn = _authorizer(ctx, _execution_role(ctx), [token, prefixed])

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-authz-api-"), authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags=_tag_map())["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="appsync-invoke",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api["arn"])

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                      lambda r: r["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="echo", type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="echo"),
                             "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="seen",
                            dataSourceName="echo", code=RESOLVER_JS,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query",
                                                             fieldName="seen"),
                             "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    tag = ctx.unique_name("t")
    body = {"query": QUERY, "operationName": "Probe", "variables": {"tag": tag}}

    def ask(header):
        return _post(url, ctx.http_verify, {"Authorization": header}, body)

    # The invoke permission can take a moment to reach AppSync; the bare token is the control.
    status, first = _wait_for(ctx, lambda: ask(token), lambda r: r[0] == 200,
                              "the authorizer accepting the bare token", 120.0)
    expected = {
        "token": token, "apiId": api_id, "accountId": ctx.account, "queryString": QUERY,
        "operationName": "Probe", "variables": json.dumps({"tag": tag}, sort_keys=True),
    }
    assert first == {"data": {"seen": expected}}, (
        f"the authorizer saw something other than the request: got {first!r}, want {expected!r}"
    )

    status, seen = ask(prefixed)
    want_prefixed = dict(expected, token=prefixed)
    assert (status, seen) == (200, {"data": {"seen": want_prefixed}}), (
        f"a Bearer-prefixed header must reach the authorizer unchanged, scheme included; "
        f"got HTTP {status!r}: {seen!r}, want token {prefixed!r}"
    )

    # Differs from an accepted value only in the scheme's case: only the authorizer can refuse it.
    status, refused = ask(f"bearer {token}")
    assert (status, _errors(refused)) == (401, REFUSAL), (
        f"a lower-case bearer scheme the authorizer does not accept must be refused; "
        f"got HTTP {status!r}: {refused!r}"
    )
    assert "data" not in refused or refused["data"] is None, (
        f"a refused request still resolved data: {refused!r}"
    )

    status, again = ask(token)
    assert (status, again) == (200, {"data": {"seen": expected}}), (
        f"the bare token stopped working after the refusal: HTTP {status!r}: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
