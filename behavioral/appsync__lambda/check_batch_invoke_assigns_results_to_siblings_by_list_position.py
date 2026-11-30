"""batch-invoke-assigns-results-to-siblings-by-list-position."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-invoke-assigns-results-to-siblings-by-list-position"
GROUP = "lambda-batch"
SERVICES = ["appsync", "lambda"]

FANOUT = 4

SCHEMA = """schema { query: Query }
type Row { id: ID! label: String }
type Query { rows(ids: [ID!]!): [Row] }
"""

# Query.rows answers from a NONE data source, so the only function traffic is Row.label.
ROWS_CODE = """export function request(ctx) {
  return { payload: ctx.args.ids.map((id) => ({ id })) };
}

export function response(ctx) {
  return ctx.result;
}
"""

LABEL_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { operation: 'BatchInvoke', payload: { rowId: ctx.source.id } };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

# The function answers each batch in REVERSE order: element i of its list names batch item
# n-1-i and carries the batch's row ids, so a sibling's label shows which list position
# AppSync gave it within whatever batch it was part of.
FUNCTION_SOURCE = """import json


def handler(event, context):
    items = event if isinstance(event, list) else [event]
    batch = [item["rowId"] for item in items]
    return [json.dumps({"names": row, "batch": batch}) for row in reversed(batch)]
"""


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _swallow_gone(undo, *codes):
    """Run ``undo``; the resource's own not-found codes mean it is already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _bundle(source):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("rows.py", source)
    return out.getvalue()


def _budget(ctx, cap_s):
    return max(10.0, min(cap_s, _time_left(ctx) - 60.0))


def _assumable_role(ctx, iam, principal, statements):
    name = ctx.unique_name("sim2real-xsvc-bat-")[:64]
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_swallow_gone(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _post(ctx, uri, key, query):
    url, extra = ctx.endpoint_route(uri)
    resp = requests.post(url, json={"query": query}, timeout=40, verify=ctx.http_verify,
                         headers={"x-api-key": key, "Content-Type": "application/json", **extra})
    return resp.status_code, resp.json()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """BatchInvoke hands element i of the function's returned list to the i-th sibling of that
    batch, by position alone: a list returned reversed lands on each batch's siblings reversed.
    Siblings under maxBatchSize are batched, so at least one batch holds more than one.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-lambda-js.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")

    exec_role = _assumable_role(ctx, iam, "lambda.amazonaws.com", [])
    fn_name = ctx.unique_name("sim2real-xsvc-bat-fn-")[:64]
    zipped = _bundle(FUNCTION_SOURCE)
    create_deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=exec_role,
                Handler="rows.handler", Code={"ZipFile": zipped}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if ("cannot be assumed" not in exc.response["Error"]["Message"]
                    or time.monotonic() > create_deadline or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 8))  # the execution role is not yet assumable
    ctx.on_cleanup(_swallow_gone(lambda: lam.delete_function(FunctionName=fn_name),
                                 "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    invoker = _assumable_role(ctx, iam, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bat-api-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_swallow_gone(lambda: appsync.delete_graphql_api(apiId=api_id),
                                 "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    until = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < until, f"schema creation still {state!r}"
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="local_rows", type="NONE")
    lambda_ds = ctx.unique_name("sim2real_bat_ds_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=lambda_ds, type="AWS_LAMBDA",
                               serviceRoleArn=invoker,
                               lambdaConfig={"lambdaFunctionArn": fn_arn})
    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="rows",
                            dataSourceName="local_rows", code=ROWS_CODE, runtime=js)
    label = appsync.create_resolver(apiId=api_id, typeName="Row", fieldName="label",
                                    dataSourceName=lambda_ds, code=LABEL_CODE, runtime=js,
                                    maxBatchSize=10)["resolver"]
    assert label.get("maxBatchSize") == 10, f"the Row.label resolver kept {label!r}"

    stem = ctx.unique_name("r").replace("-", "")
    ids = [f"{stem}{i}" for i in range(FANOUT)]
    query = "query { rows(ids: %s) { id label } }" % json.dumps(ids)
    uri = api["uris"]["GRAPHQL"]

    # The invoker role is new; its first use may be refused until IAM has propagated it.
    answer_by = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        status, body = _post(ctx, uri, key, query)
        if status == 200 and not body.get("errors"):
            break
        assert time.monotonic() < answer_by and attempt < 9, (
            f"the batched query never answered cleanly: HTTP {status} {body!r}")
        time.sleep(min(2 ** attempt, 8))

    rows = body["data"]["rows"]
    assert [r["id"] for r in rows] == ids, f"the parent rows came back as {rows!r}"
    sizes = []
    for row in rows:
        seen = json.loads(row["label"])
        batch = seen["batch"]
        assert row["id"] in batch, (
            f"row {row['id']!r} got a label from a batch that did not hold it: {seen!r}")
        slot = batch.index(row["id"])
        assert seen["names"] == batch[len(batch) - 1 - slot], (
            f"row {row['id']!r} sits at position {slot} of batch {batch!r} but received the "
            f"element naming {seen['names']!r}; a reversed list must land positionally")
        sizes.append(len(batch))
    assert max(sizes) > 1, (
        f"no batch held more than one of the {FANOUT} siblings (sizes {sizes!r}); "
        "maxBatchSize 10 batches them")

    # A one-element batch maps its single result to its only sibling.
    lone = f"{stem}x"
    status, body = _post(ctx, uri, key, 'query { rows(ids: ["%s"]) { id label } }' % lone)
    assert status == 200 and not body.get("errors"), f"single-row query: HTTP {status} {body!r}"
    only = body["data"]["rows"]
    assert [r["id"] for r in only] == [lone], f"a one-row query answered {only!r}"
    assert json.loads(only[0]["label"]) == {"names": lone, "batch": [lone]}, (
        f"a one-row batch answered {only!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
