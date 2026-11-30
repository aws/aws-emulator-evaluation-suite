"""direct-lambda-batch-answer-shorter-than-batch-rejected."""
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

CHECK = "direct-lambda-batch-answer-shorter-than-batch-rejected"
GROUP = "direct-lambda-batching"
SERVICES = ["appsync", "lambda"]

# A batch whose parents carry the "cut" prefix is answered with one result too few.
_HANDLER = """
def handler(event, context):
    answers = [f"ok:{item['source']['code']}" for item in event]
    if any(item["source"]["code"].startswith("cut") for item in event):
        answers.pop()
    return answers
"""

_SDL = """
type Row { code: ID! tag: String }
type Query { rows(kind: String!): [Row] }
schema { query: Query }
"""

_ROWS_JS = """
export function request(ctx) {
  return { payload: [1, 2, 3].map((n) => ({ code: `${ctx.args.kind}${n}` })) };
}
export function response(ctx) {
  return ctx.result;
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package(source: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("index.py", source)
    return raw.getvalue()


def _ssl(verify) -> ssl.SSLContext:
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _ask(ctx, url: str, key: str, kind: str) -> tuple[int, dict]:
    query = {"query": "query R($k: String!) { rows(kind: $k) { code tag } }",
             "variables": {"k": kind}}
    target, extra = ctx.endpoint_route(url)
    request = urllib.request.Request(
        target, data=json.dumps(query).encode(), method="POST",
        headers={"content-type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_ssl(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _served(ctx, url: str, key: str) -> dict:
    """Ask for the full batch until the key and the role grant reach the endpoint."""
    want = [{"code": f"full{n}", "tag": f"ok:full{n}"} for n in (1, 2, 3)]
    status, body = 0, {}
    for attempt in range(15):
        status, body = _ask(ctx, url, key, "full")
        if status == 200 and (body.get("data") or {}).get("rows") == want:
            return body
        if (ctx.time_left() or 600) < 60:
            break
        time.sleep(min(1 + attempt, 6))
    raise AssertionError(f"the full batch never resolved to {want!r}; last {status}: {body!r}")


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while Lambda cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _package(_HANDLER)}, Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt == 9 or (ctx.time_left() or 600) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _role(ctx, iam, principal: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-short-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    return name, arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A batched direct Lambda resolver whose function answers fewer results than the batch it
    was sent fails those fields with an error, while a full-length answer resolves every one.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/tutorial-lambda-resolvers.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")

    fn_role, fn_role_arn = _role(ctx, iam, "lambda.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    fn_name = ctx.unique_name("sim2real-xsvc-short-")
    fn_arn = _make_function(ctx, lam, fn_name, fn_role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ds_role, ds_role_arn = _role(ctx, iam, "appsync.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=ds_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=ds_role, PolicyName="call-function",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=ds_role, PolicyName="call-function"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-short-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    until = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 600) - 60))
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE") or time.monotonic() > until:
            break
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="rows", type="NONE")
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="rows",
                            dataSourceName="rows", runtime=_RUNTIME, code=_ROWS_JS)
    appsync.create_data_source(
        apiId=api_id, name="tagger", type="AWS_LAMBDA", serviceRoleArn=ds_role_arn,
        lambdaConfig={"lambdaFunctionArn": fn_arn},
    )
    appsync.create_resolver(apiId=api_id, typeName="Row", fieldName="tag",
                            dataSourceName="tagger", maxBatchSize=10)

    url = api["uris"]["GRAPHQL"]
    _served(ctx, url, key)

    status, body = _ask(ctx, url, key, "cut")
    assert status == 200, f"the short batch answered HTTP {status}: {body!r}"
    rows = body.get("data", {}).get("rows")
    assert rows == [{"code": f"cut{n}", "tag": None} for n in (1, 2, 3)], (
        f"a short batch answer should leave every tag null; got {body!r}"
    )
    message = ("Response from Lambda for Batch invocation must match in size and order the given "
               "input batch. Expected list of size 3 but got a list of size 2 instead.")
    got = sorted((tuple(e["path"]), e["errorType"], e["message"]) for e in body["errors"])
    assert got == [(("rows", n, "tag"), "Lambda:IllegalArgument", message) for n in (0, 1, 2)], (
        f"a short batch answer should fail each of the three tags; errors were {got!r}"
    )

    body = _served(ctx, url, key)
    assert "errors" not in body, f"after the short batch, the full batch reported {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
