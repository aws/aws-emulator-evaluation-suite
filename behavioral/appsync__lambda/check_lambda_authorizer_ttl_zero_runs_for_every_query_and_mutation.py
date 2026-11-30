"""lambda-authorizer-ttl-zero-runs-for-every-query-and-mutation."""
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

CHECK = "lambda-authorizer-ttl-zero-runs-for-every-query-and-mutation"
GROUP = "authorization"
SERVICES = ["appsync", "lambda"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Stamp { invocation: String operation: String }
type Query { stamp: Stamp }
type Mutation { restamp: Stamp }
"""

# Each authorizer run stamps its own Lambda request id and the GraphQL operation it was asked
# about into resolverContext, so a resolver can show which run authorized its request.
STAMPER_SRC = """def handler(event, context):
    token = event.get("authorizationToken") or ""
    operation = (event.get("requestContext") or {}).get("operationName") or ""
    return {
        "isAuthorized": token.startswith("stamp-"),
        "resolverContext": {"invocation": context.aws_request_id, "operation": operation},
    }
"""

ECHO_CONTEXT_JS = """export function request(ctx) {
  return { payload: ctx.identity.resolverContext };
}

export function response(ctx) {
  return ctx.result;
}
"""


def _window(ctx, cap_s: float) -> float:
    """A monotonic deadline no further than ``cap_s`` and inside the check's remaining time."""
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))


def _undo(fn, *gone: str):
    """Teardown that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _stamper(ctx, iam, lam) -> tuple[str, str]:
    """A permissionless execution role and the authorizer function running under it."""
    role = ctx.unique_name("sim2real-xsvc-ttl0-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("stamper.py", STAMPER_SRC)
    name = ctx.unique_name("sim2real-xsvc-ttl0-fn-")
    deadline, pause = _window(ctx, 120.0), 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="stamper.handler", Code={"ZipFile": archive.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda at once.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() + pause > deadline
            ):
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _graphql(ctx, url: str, token: str, document: str, operation: str):
    context = ssl.create_default_context(
        cafile=ctx.http_verify if isinstance(ctx.http_verify, str) else None
    )
    request = urllib.request.Request(
        url, method="POST",
        data=json.dumps({"query": document, "operationName": operation}).encode(),
        headers={"content-type": "application/json", "authorization": token},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With authorizerResultTtlInSeconds 0 AppSync runs the Lambda authorizer afresh for every
    query and mutation, even with an unchanged token, and for the operation actually sent.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_name, fn_arn = _stamper(ctx, iam, lam)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-ttl0-"),
        authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    stored = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["lambdaAuthorizerConfig"]
    assert stored.get("authorizerResultTtlInSeconds") == 0, (
        f"the API did not keep a zero authorizer TTL: {stored!r}"
    )

    lam.add_permission(
        FunctionName=fn_name, StatementId="appsync-authorizer", Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com", SourceArn=api["arn"],
    )
    ctx.on_cleanup(_undo(
        lambda: lam.remove_permission(FunctionName=fn_name, StatementId="appsync-authorizer"),
        "ResourceNotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    deadline = _window(ctx, 120.0)
    while True:
        schema = appsync.get_schema_creation_status(apiId=api_id)
        if schema["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert schema["status"] == "SUCCESS", f"the schema did not build: {schema!r}"

    appsync.create_data_source(apiId=api_id, name="nothing", type="NONE")
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="nothing"),
                         "NotFoundException"))
    for type_name, field in (("Query", "stamp"), ("Mutation", "restamp")):
        appsync.create_resolver(
            apiId=api_id, typeName=type_name, fieldName=field, dataSourceName="nothing",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=ECHO_CONTEXT_JS,
        )
        ctx.on_cleanup(_undo(
            lambda t=type_name, f=field: appsync.delete_resolver(apiId=api_id, typeName=t,
                                                                 fieldName=f),
            "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    token = ctx.unique_name("stamp-")
    look = "query Look { stamp { invocation operation } }"
    touch = "mutation Touch { restamp { invocation operation } }"

    # AppSync answers 401 until the new invoke permission reaches it; the first authorized
    # answer is the barrier before anything is compared.
    deadline, pause, answers = _window(ctx, 180.0), 2.0, []
    for _ in range(10):
        status, body = _graphql(ctx, url, token, "query Warm { stamp { invocation } }", "Warm")
        answers.append((status, body))
        if status == 200 and not body.get("errors"):
            break
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    assert answers[-1][0] == 200 and not answers[-1][1].get("errors"), (
        f"the Lambda authorizer never authorized a request: {answers[-3:]!r}"
    )

    stamps = []
    for document, field, operation in ((look, "stamp", "Look"), (look, "stamp", "Look"),
                                       (touch, "restamp", "Touch")):
        status, body = _graphql(ctx, url, token, document, operation)
        assert status == 200 and not body.get("errors"), (
            f"{operation} with an authorized token failed: {status!r} {body!r}"
        )
        stamp = (body.get("data") or {}).get(field) or {}
        assert stamp.get("operation") == operation, (
            f"the authorizer run behind {operation} saw operation {stamp.get('operation')!r}"
        )
        assert stamp.get("invocation"), f"{operation} carried no authorizer invocation: {body!r}"
        stamps.append(stamp["invocation"])
    assert len(set(stamps)) == 3, (
        f"two queries and a mutation with one token must each run the authorizer once: "
        f"{len(set(stamps))} distinct invocation(s) behind 3 requests"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
