"""batch-invoke-event-delivers-siblings-as-one-list-payload."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-invoke-event-delivers-siblings-as-one-list-payload"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

# The function records how many items one event carried and which ids they named, and answers a
# non-null value per item that only a synchronous invocation would hand back to the fields.
_FUNCTION = """
import boto3

def handler(event, context):
    ids = sorted(item["id"] for item in event)
    boto3.client("lambda").tag_resource(
        Resource=context.invoked_function_arn,
        Tags={"batch-" + ids[0]: str(len(event)) + ":" + "+".join(ids)})
    return ["answered-" + item["id"] for item in event]
"""

_SCHEMA = """
type Card { id: String! touch: String }
type Query { cards(ids: [String!]!): [Card] }
schema { query: Query }
"""

_LIST_REQUEST = '{"version": "2018-05-29", "payload": $util.toJson($context.arguments.ids)}'
_LIST_RESPONSE = """#set($cards = [])
#foreach($id in $context.result)
$util.qr($cards.add({"id": $id}))
#end
$util.toJson($cards)"""

_BATCH_REQUEST = """{
  "version": "2018-05-29",
  "operation": "BatchInvoke",
  "invocationType": "Event",
  "payload": { "id": $util.toJson($context.source.id) }
}"""

_BATCH_RESPONSE = "$util.toJson($context.result)"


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


def _until(ctx, probe, what, cap=120.0):
    """Return ``probe()``'s first truthy value; raise naming ``what`` and the last value."""
    left = ctx.time_left()
    stop = time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 30)))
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


def _assumable(ctx, iam, service, action, resource):
    """A role for ``service`` allowed ``action`` on ``resource`` alone; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-bevt-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                         "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """BatchInvoke with invocationType Event sends the sibling fields of one query to the function
    as a single asynchronous event whose payload is the list of items; each field answers null,
    not the value the function returns.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-mapping-template-reference-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    gql = ctx.client("appsync")
    logs = ctx.client("logs")
    mark = {"sim2real": CHECK}

    fn = ctx.unique_name("sim2real-xsvc-bevt-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    exec_arn = _assumable(ctx, iam, "lambda.amazonaws.com", "lambda:TagResource", fn_arn)
    source_arn = _assumable(ctx, iam, "appsync.amazonaws.com", "lambda:InvokeFunction", fn_arn)

    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Handler="index.handler",
                                Role=exec_arn, Code={"ZipFile": _archive(_FUNCTION)},
                                Timeout=15, Tags=mark)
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

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bevt-"),
                                 authenticationType="API_KEY", tags=mark)["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _until(ctx, lambda: (lambda s: s if s["status"] in ("SUCCESS", "FAILED") else None)(
        gql.get_schema_creation_status(apiId=api_id)), "schema creation finishing")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    gql.create_data_source(apiId=api_id, name="echo", type="NONE")
    gql.create_data_source(apiId=api_id, name="toucher", type="AWS_LAMBDA",
                           serviceRoleArn=source_arn, lambdaConfig={"lambdaFunctionArn": fn_arn})
    gql.create_resolver(apiId=api_id, typeName="Query", fieldName="cards", dataSourceName="echo",
                        requestMappingTemplate=_LIST_REQUEST,
                        responseMappingTemplate=_LIST_RESPONSE)
    gql.create_resolver(apiId=api_id, typeName="Card", fieldName="touch",
                        dataSourceName="toucher", requestMappingTemplate=_BATCH_REQUEST,
                        responseMappingTemplate=_BATCH_RESPONSE, maxBatchSize=5)
    target, extra = ctx.endpoint_route(api["uris"]["GRAPHQL"])

    ids = sorted(uuid.uuid4().hex[:12] for _ in range(3))
    query = "query($ids: [String!]!) { cards(ids: $ids) { id touch } }"

    def accepted():
        resp = requests.post(target, json={"query": query, "variables": {"ids": ids}},
                             timeout=30, verify=ctx.http_verify,
                             headers={"x-api-key": key, **extra})
        assert resp.status_code == 200, f"the query gave HTTP {resp.status_code}: {resp.text[:300]!r}"
        body = resp.json()
        return body if "errors" not in body else None

    # Retried only while the data source's new role may not yet invoke the function; a refused
    # invocation sends no event, so the ids are reused.
    body = _until(ctx, accepted, "the query resolving without errors")
    expected = {"data": {"cards": [{"id": i, "touch": None} for i in ids]}}
    assert body == expected, (
        f"the query answered {body!r}, expected every touch null rather than the function's answer"
    )

    # Asynchronous delivery is at least once; a repeated event writes the same tag again.
    def recorded():
        found = lam.list_tags(Resource=fn_arn)["Tags"]
        return {k: v for k, v in found.items() if k.startswith("batch-")} or None

    batches = _until(ctx, recorded, "the asynchronous batch event reaching the function")
    assert batches == {f"batch-{ids[0]}": "3:" + "+".join(ids)}, (
        f"the function recorded the batches {batches!r}; expected one event of all three ids"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
