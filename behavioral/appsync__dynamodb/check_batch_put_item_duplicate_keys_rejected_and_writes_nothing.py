"""batch-put-item-duplicate-keys-rejected-and-writes-nothing."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-item-duplicate-keys-rejected-and-writes-nothing"
GROUP = "batch-operations"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
schema { query: Query mutation: Mutation }
type Query { noop: String }
type Mutation { storePair(first: ID!, second: ID!): Int }
"""

# One BatchPutItem of two rows; the rows collide when both arguments name the same key.
CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const rows = [
    util.dynamodb.toMapValues({ sku: ctx.args.first, slot: 'one' }),
    util.dynamodb.toMapValues({ sku: ctx.args.second, slot: 'two' }),
  ];
  const tables = {};
  tables['__TABLE__'] = rows;
  return { operation: 'BatchPutItem', tables };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data['__TABLE__'].length;
}
"""

STORE = "mutation S($a: ID!, $b: ID!) { storePair(first: $a, second: $b) }"
WHY_DUPLICATE = "Provided list of item keys contains duplicates"


def _undo(fn, *gone_codes):
    """A cleanup that tolerates only the resource's own not-found codes and raises on anything else."""

    def cleanup():
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _budget(ctx, cap):
    """Seconds a wait may take: ``cap``, never past the check's remaining time, never under 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _poll(ctx, read, done, what, cap=120.0):
    """Read every 2 s until ``done(read())`` holds; raise naming the last read when time runs out."""
    end = time.monotonic() + _budget(ctx, cap)
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not happen in time; last read {seen!r}")
        time.sleep(2)


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, url, key, document, variables):
    """POST one GraphQL document with the API key; the decoded body."""
    payload = json.dumps({"query": document, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return {"status": err.code, **json.loads(err.read() or b"{}")}


def _role_pending(answer):
    """True while AppSync cannot yet use the data source role created moments ago."""
    text = json.dumps(answer.get("errors") or [])
    return "assume" in text.lower() or "not authorized to perform" in text


def _send_once_role_ready(ctx, url, key, document, variables):
    """The first data-plane call, resent with backoff only while the new role propagates."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    answer = {}
    for attempt in range(10):
        answer = _send(ctx, url, key, document, variables)
        if not _role_pending(answer) or time.monotonic() > deadline:
            return answer
        time.sleep(min(2 * 2 ** attempt, 15))
    return answer


def _stored(ddb, table, sku):
    return ddb.get_item(TableName=table, Key={"sku": {"S": sku}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A BatchPutItem resolver obeys DynamoDB's BatchWriteItem rules: two rows with distinct keys
    are both stored, while two rows sharing one key are refused as duplicates and neither is stored.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-put-item.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-pairs-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-pairs-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:BatchWriteItem"], "Resource": table_arn}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch-write"),
                         "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-pairs-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"the schema did not become active: {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="pairs", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="pairs"),
                         "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="storePair", dataSourceName="pairs",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE.replace("__TABLE__", table),
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation",
                                                         fieldName="storePair"), "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    left_sku, right_sku, twin_sku = (ctx.unique_name(f"sku-{tag}-") for tag in ("l", "r", "t"))
    distinct = _send_once_role_ready(ctx, url, key, STORE, {"a": left_sku, "b": right_sku})
    assert not distinct.get("errors"), f"a batch of two distinct keys answered errors: {distinct!r}"
    assert distinct["data"]["storePair"] == 2, f"a batch of two distinct keys reported {distinct!r}"
    slots = {sku: (_stored(ddb, table, sku) or {}).get("slot", {}).get("S")
             for sku in (left_sku, right_sku)}
    assert slots == {left_sku: "one", right_sku: "two"}, (
        f"after a batch of two distinct keys the table holds slots {slots!r}"
    )

    twins = _send(ctx, url, key, STORE, {"a": twin_sku, "b": twin_sku})
    errors = twins.get("errors") or []
    assert len(errors) == 1 and twins.get("data", {}).get("storePair") is None, (
        f"a batch naming one key twice was not refused once: {twins!r}"
    )
    message = errors[0].get("message", "")
    reason, _, origin = message.partition(" (Service: ")
    got = (errors[0].get("errorType"), reason, origin.partition(", Request ID: ")[0])
    assert got == ("DynamoDB:DynamoDbException", WHY_DUPLICATE, "DynamoDb, Status Code: 400"), (
        f"a batch naming one key twice answered {got!r}"
    )
    assert _stored(ddb, table, twin_sku) is None, (
        f"the refused batch still stored its key: {_stored(ddb, table, twin_sku)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
