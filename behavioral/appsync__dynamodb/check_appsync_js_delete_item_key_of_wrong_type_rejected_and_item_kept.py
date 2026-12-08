"""appsync-js-delete-item-key-of-wrong-type-rejected-and-item-kept."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-delete-item-key-of-wrong-type-rejected-and-item-kept"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SDL = """
type Part { sku: String! bin: String }
type Query { ping: String }
type Mutation { retire(sku: String!, numeric: Boolean!): Part }
schema { query: Query mutation: Mutation }
"""

# The key value is the same string either way; only its DynamoDB type differs.
_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const typed = ctx.args.numeric ? { N: ctx.args.sku } : { S: ctx.args.sku };
  return { operation: 'DeleteItem', key: { sku: typed } };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_RETIRE = "mutation R($s: String!, $n: Boolean!) { retire(sku: $s, numeric: $n) { sku bin } }"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, want: float) -> float:
    """``want`` seconds, shortened to fit the time the runner still gives the check."""
    left = ctx.time_left()
    return want if left is None else max(15.0, min(want, left - 40.0))


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _retire(ctx, url: str, key: str, sku: str, numeric: bool) -> dict:
    resp = requests.post(url, json={"query": _RETIRE, "variables": {"s": sku, "n": numeric}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    return resp.json()


def _refused_role(error: dict) -> bool:
    """True for the answers a just-created data source role gets until IAM has propagated it."""
    message = error.get("message") or ""
    return (error.get("errorType") == "Unauthorized" or "not authorized to perform" in message
            or message.startswith("The security token included in the request is invalid"))


def _not_yet_permitted(body: dict) -> bool:
    """True while the answer is the new role still being refused, not a resolver outcome."""
    return any(_refused_role(e) for e in body.get("errors") or [])


def _past_role_propagation(call) -> dict:
    """``call()`` repeated, with backoff and at most 10 times, while the answer is the new role
    still being refused rather than a resolver outcome; that answer can recur after a success."""
    delay = 2.0
    for _ in range(10):
        body = call()
        if not _not_yet_permitted(body):
            return body
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"the data source role never became usable; last answer {body!r}")


def _stored(ddb, table: str, sku: str):
    return ddb.get_item(TableName=table, Key={"sku": {"S": sku}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A DeleteItem request whose key value carries type N for a string partition key is refused
    by DynamoDB and the item stays stored; the same key typed S deletes it and returns it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-deleteitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-parts-")
    created = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    table_arn = created["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-parts-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="retire-parts", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:DeleteItem"], "Resource": table_arn}]}))

    # Numeric-looking strings, so the same characters are a valid N value too.
    kept, warmup = "4417", "4418"
    for sku in (kept, warmup):
        ddb.put_item(TableName=table, Item={"sku": {"S": sku}, "bin": {"S": f"bin-{sku}"}})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-parts-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            break
        if status["status"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"the schema did not reach SUCCESS: {status!r}")
        time.sleep(2)

    appsync.create_data_source(apiId=api_id, name="parts", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="retire",
                            dataSourceName="parts", kind="UNIT", runtime=_RUNTIME, code=_CODE)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    # Positive control on a second item: a correctly typed key deletes and returns it.
    control = _past_role_propagation(lambda: _retire(ctx, url, key, warmup, False))
    assert control == {"data": {"retire": {"sku": warmup, "bin": f"bin-{warmup}"}}}, (
        f"deleting with a string-typed key answered {control!r}, expected the deleted item")
    assert _stored(ddb, table, warmup) is None, "the control item is still stored after its delete"

    refused = _past_role_propagation(lambda: _retire(ctx, url, key, kept, True))
    assert refused.get("data") == {"retire": None}, (
        f"a number-typed key for a string key still produced data: {refused!r}")
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {refused!r}"
    got = (errors[0].get("errorType"), (errors[0].get("message") or "").split(" (Service: ")[0])
    want = ("DynamoDB:DynamoDbException", "The provided key element does not match the schema")
    assert got == want, f"the mistyped key's error (errorType, message) is {got!r}, want {want!r}"

    item = _stored(ddb, table, kept)
    assert item == {"sku": {"S": kept}, "bin": {"S": f"bin-{kept}"}}, (
        f"the item a refused delete named reads {item!r}, expected it unchanged")

    fixed = _past_role_propagation(lambda: _retire(ctx, url, key, kept, False))
    assert fixed == {"data": {"retire": {"sku": kept, "bin": f"bin-{kept}"}}}, (
        f"the same delete with the key typed S answered {fixed!r}")
    assert _stored(ddb, table, kept) is None, "the item is still stored after the corrected delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
