"""lambda-authorizer-event-reflects-each-request-into-resolver-context."""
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

CHECK = "lambda-authorizer-event-reflects-each-request-into-resolver-context"
GROUP = "lambda-authorization"
SERVICES = ["appsync", "lambda"]

SCHEMA = """
type Query {
  mirror(label: String!, count: Int): String
  other: String
}
schema { query: Query }
"""

# The authorizer copies what its event carried into resolverContext, flattened to strings.
_AUTHORIZER = '''
import json

def handler(event, context):
    rc = event.get("requestContext") or {}
    headers = {k.lower(): v for k, v in (event.get("requestHeaders") or {}).items()}
    return {
        "isAuthorized": True,
        "ttlOverride": 0,
        "resolverContext": {
            "token": str(event.get("authorizationToken")),
            "api": str(rc.get("apiId")),
            "account": str(rc.get("accountId")),
            "operation": str(rc.get("operationName")),
            "query": str(rc.get("queryString")),
            "variables": json.dumps(rc.get("variables"), sort_keys=True),
            "marker": str(headers.get("x-mirror-marker")),
        },
    }
'''

_MIRROR = """
export function request(ctx) {
  return { payload: null };
}
export function response(ctx) {
  return JSON.stringify(ctx.identity.resolverContext);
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
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("authz.py", source)
    return buf.getvalue()


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url: str, headers: dict, document: dict):
    req = urllib.request.Request(
        ctx.endpoint_url(url), data=json.dumps(document).encode(), method="POST",
        headers={"content-type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda authorizer is handed each request's token, API id, account, operation name, query
    text, variables and headers, and what it returns reaches the resolver as resolverContext.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-mirrorfn-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-mirror-")[:64]
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="authz.handler",
                Code={"ZipFile": _package(_AUTHORIZER)}, Timeout=5, MemorySize=128,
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

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-mirror-"), authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id),
                            "NotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="appsync-mirror",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api["arn"])
    ctx.on_cleanup(_gone_ok(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="appsync-mirror"),
        "ResourceNotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    schema_wait = time.monotonic() + _bounded(ctx, 60.0)
    while True:
        built = appsync.get_schema_creation_status(apiId=api_id)
        if built["status"] in ("SUCCESS", "FAILED") or time.monotonic() > schema_wait:
            break
        time.sleep(1)
    assert built["status"] == "SUCCESS", f"the schema did not build: {built!r}"
    source = "mirrornone_" + uuid.uuid4().hex[:8]
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                            "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="mirror", kind="UNIT",
                            dataSourceName=source, code=_MIRROR,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    ctx.on_cleanup(_gone_ok(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="mirror"),
        "NotFoundException"))

    url = api["uris"]["GRAPHQL"]
    query = (
        "query First($label: String!) { mirror(label: $label) }\n"
        "query Second($label: String!, $count: Int) { mirror(label: $label, count: $count) }"
    )

    def ask(token, marker, operation, variables):
        return _post(ctx, url, {"authorization": token, "x-mirror-marker": marker},
                     {"query": query, "operationName": operation, "variables": variables})

    # Until the invoke grant propagates the API answers 401; wait for one authorized answer.
    warm = None
    ready_by = time.monotonic() + _bounded(ctx, 120.0)
    for attempt in range(12):
        warm = ask("warm-token", "warm", "First", {"label": "warm"})
        if warm[0] == 200 and (warm[1].get("data") or {}).get("mirror") or (
            time.monotonic() > ready_by
        ):
            break
        time.sleep(min(2 ** attempt, 8))
    assert warm and warm[0] == 200 and warm[1]["data"]["mirror"], (
        f"the API never answered an authorized request: {warm!r}")

    legs = [
        ("tok-" + uuid.uuid4().hex, "m-" + uuid.uuid4().hex[:10], "First",
         {"label": "a-" + uuid.uuid4().hex[:6]}),
        ("tok-" + uuid.uuid4().hex, "m-" + uuid.uuid4().hex[:10], "Second",
         {"label": "b-" + uuid.uuid4().hex[:6], "count": 7}),
    ]
    for token, marker, operation, variables in legs:
        status, body = ask(token, marker, operation, variables)
        assert status == 200 and not body.get("errors"), (
            f"the {operation} request was not answered cleanly: {status!r} {body!r}")
        seen = json.loads(body["data"]["mirror"])
        expected = {
            "token": token,
            "api": api_id,
            "account": ctx.account,
            "operation": operation,
            "query": query,
            "variables": json.dumps(variables, sort_keys=True),
            "marker": marker,
        }
        assert seen == expected, (
            f"the resolver's resolverContext for {operation} should mirror that request's "
            f"authorizer event; mismatched keys "
            f"{sorted(k for k in expected if seen.get(k) != expected[k])!r}, got {seen!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
