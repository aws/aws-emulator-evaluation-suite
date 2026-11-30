"""batch-invoke-short-result-list-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-invoke-short-result-list-rejected"
GROUP = "lambda-resolver"
SERVICES = ["appsync", "lambda"]

SDL = """schema { query: Query }
type Item {
  id: ID!
  whole: String
  short: String
}
type Query {
  items(ids: [ID!]!): [Item]
}
"""

# The function tags itself with the ids of each batch it serves, then answers one value per item
# in request order; for the "short" field it drops the last answer.
HANDLER = '''import boto3

_lambda = boto3.client("lambda")


def handler(event, context):
    field = event[0]["field"]
    ids = [item["id"] for item in event]
    _lambda.tag_resource(
        Resource=context.invoked_function_arn,
        Tags={"seen-" + field: "_".join(ids)},
    )
    answers = ["value-" + i for i in ids]
    return answers[:-1] if field == "short" else answers
'''

MAX_BATCH = 10

# A NONE data source turns the argument list into parent items with no backend call.
PARENTS_REQUEST = '{"version": "2018-05-29", "payload": $util.toJson($ctx.args.ids)}'
PARENTS_RESPONSE = (
    '#set($out = [])#foreach($id in $ctx.result)$util.qr($out.add({"id": $id}))#end'
    "$util.toJson($out)"
)
BATCH_RESPONSE = (
    "#if($ctx.error)$util.error($ctx.error.message, $ctx.error.type)#end"
    "$util.toJson($ctx.result)"
)


def _batch_vtl(field):
    return (
        '{"version": "2018-05-29", "operation": "BatchInvoke", '
        '"payload": {"field": "' + field + '", "id": $util.toJson($ctx.source.id)}}'
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _window(ctx, cap_s):
    """A wait of at most cap_s that always leaves the runner time for teardown."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 60.0))


def _poll(ctx, read, done, what, cap_s=180.0):
    end = time.monotonic() + _window(ctx, cap_s)
    pause = 1.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; last observation {got!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _with_new_role(ctx, call, retry_code):
    """Retry a call a brand-new IAM role is not yet usable for; IAM reports no readiness."""
    end = time.monotonic() + _window(ctx, 120.0)
    pause = 2.0
    for _ in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(16.0, pause * 2)
    return call()


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _role(ctx, iam, principal, statements):
    name = ctx.unique_name("sim2real-xsvc-bsr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="grant",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _seen(lam, fn_arn):
    return {k: v for k, v in lam.list_tags(Resource=fn_arn)["Tags"].items()
            if k.startswith("seen-")}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BatchInvoke function answering fewer results than the batch it was sent fails every
    sibling with Lambda:IllegalArgument and maps no result onto any of them.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    svc = ctx.client("appsync")

    fn_name = ctx.unique_name("sim2real-xsvc-bsr-fn-")
    own_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    exec_role = _role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": own_arn},
    ])
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _with_new_role(ctx, lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Role=exec_role, Handler="index.handler",
        Code={"ZipFile": _zip(HANDLER)}, Timeout=20, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ds_role = _role(ctx, iam, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
    ])

    api = svc.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bsr-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    svc.start_schema_creation(apiId=api_id, definition=SDL.encode())
    schema = _poll(ctx, lambda: svc.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation", 120.0)
    assert schema == "SUCCESS", f"schema creation ended {schema!r}, expected 'SUCCESS'"
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    svc.create_data_source(apiId=api_id, name="fn", type="AWS_LAMBDA", serviceRoleArn=ds_role,
                           lambdaConfig={"lambdaFunctionArn": fn_arn})
    ctx.on_cleanup(_teardown(lambda: svc.delete_data_source(apiId=api_id, name="fn"),
                             "NotFoundException"))
    svc.create_data_source(apiId=api_id, name="parents", type="NONE")
    ctx.on_cleanup(_teardown(lambda: svc.delete_data_source(apiId=api_id, name="parents"),
                             "NotFoundException"))
    svc.create_resolver(apiId=api_id, typeName="Query", fieldName="items",
                        dataSourceName="parents", requestMappingTemplate=PARENTS_REQUEST,
                        responseMappingTemplate=PARENTS_RESPONSE)
    ctx.on_cleanup(_teardown(
        lambda: svc.delete_resolver(apiId=api_id, typeName="Query", fieldName="items"),
        "NotFoundException"))
    for field in ("whole", "short"):
        made = svc.create_resolver(apiId=api_id, typeName="Item", fieldName=field,
                                   dataSourceName="fn", maxBatchSize=MAX_BATCH,
                                   requestMappingTemplate=_batch_vtl(field),
                                   responseMappingTemplate=BATCH_RESPONSE)["resolver"]
        ctx.on_cleanup(_teardown(
            lambda f=field: svc.delete_resolver(apiId=api_id, typeName="Item", fieldName=f),
            "NotFoundException"))
        assert made.get("maxBatchSize") == MAX_BATCH, (
            f"{field} resolver kept maxBatchSize {made.get('maxBatchSize')!r}, "
            f"expected {MAX_BATCH}")

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def ask(field, ids):
        query = "query Q($ids: [ID!]!) { items(ids: $ids) { id " + field + " } }"
        resp = requests.post(url, json={"query": query, "variables": {"ids": ids}},
                             headers={"x-api-key": key}, timeout=40, verify=ctx.http_verify)
        assert resp.status_code == 200, (
            f"{field} answered HTTP {resp.status_code}: {resp.text[:300]!r}")
        return resp.json()

    def batch(prefix):
        base = uuid.uuid4().hex[:8]
        return [f"{prefix}{base}{i}" for i in range(3)]

    # Twin control: a complete result list maps element i onto sibling i. The first answer also
    # waits out the service role's invoke grant taking effect.
    whole_ids = batch("w")
    control = _poll(ctx, lambda: ask("whole", whole_ids),
                    lambda b: not b.get("errors"), "the complete-list resolver answering", 240.0)
    assert control == {"data": {"items": [{"id": i, "whole": f"value-{i}"} for i in whole_ids]}}, (
        f"a complete batch answer must land on its siblings in order, got {control!r}")

    short_ids = batch("s")
    refused = ask("short", short_ids)
    assert refused.get("data") == {"items": [{"id": i, "short": None} for i in short_ids]}, (
        f"no result of a short list may reach any sibling, got data {refused.get('data')!r}")
    message = (
        "Response from Lambda for Batch invocation must match in size and order the given input "
        f"batch. Expected list of size {len(short_ids)} but got a list of size "
        f"{len(short_ids) - 1} instead."
    )
    errors = sorted(
        ((e.get("path"), e.get("errorType"), e.get("message")) for e in refused.get("errors") or []),
        key=lambda row: repr(row[0]),
    )
    expected = [(["items", n, "short"], "Lambda:IllegalArgument", message)
                for n in range(len(short_ids))]
    assert errors == expected, f"expected one error per sibling {expected!r}, got {errors!r}"

    # The refusal is AppSync's reading of the answer: the function did run, for all items.
    seen = _poll(ctx, lambda: _seen(lam, fn_arn),
                 lambda t: t.get("seen-short") == "_".join(short_ids),
                 "the short-list batch invocation's tag", 60.0)
    assert seen.get("seen-whole") == "_".join(whole_ids), (
        f"the control batch must have carried every sibling, tags are {seen!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
