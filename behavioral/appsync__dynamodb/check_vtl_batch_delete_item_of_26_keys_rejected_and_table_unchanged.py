"""vtl-batch-delete-item-of-26-keys-rejected-and-table-unchanged."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-batch-delete-item-of-26-keys-rejected-and-table-unchanged"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

LIMIT = 25

SDL = """schema { query: Query mutation: Mutation }
type Gone { sku: ID }
type Query { noop: String }
type Mutation { purge(skus: [ID!]!): [Gone] }
"""

# @@T@@ becomes the check's table name; the template builds one typed key per argument.
REQUEST_VTL = """#set($keys = [])
#foreach($s in $ctx.args.skus)
  $util.qr($keys.add({"sku": $util.dynamodb.toDynamoDB($s)}))
#end
{
  "version": "2018-05-29",
  "operation": "BatchDeleteItem",
  "tables": { "@@T@@": $util.toJson($keys) }
}
"""

RESPONSE_VTL = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.data.get("@@T@@"))
"""

PURGE = "mutation P($skus: [ID!]!) { purge(skus: $skus) { sku } }"

# Answers AppSync gives while the role created moments ago is not yet usable by it.
PROPAGATING = (
    "Unable to assume role",
    "The security token included in the request is invalid",
    "is not authorized to perform",
)


def _undo(fn, *gone):
    """A cleanup that raises on a failed delete unless the code says it is already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx, cap_s):
    """Seconds a wait may take: ``cap_s`` bounded by what the runner leaves, never below 5."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _until(ctx, read, done, what, cap_s=120.0):
    """Read every 2 s until ``done(value)``; raise with the last value when the wait runs out."""
    end = time.monotonic() + _budget(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(2)


def _post(ctx, url, key, skus):
    resp = requests.post(url, json={"query": PURGE, "variables": {"skus": skus}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    return resp.status_code, (resp.json() if resp.content else {})


def _settling(body):
    return any(any(m in (e.get("message") or "") for m in PROPAGATING)
               for e in body.get("errors") or [])


def _purge(ctx, url, key, skus):
    """POST the mutation, sending it again (at most 10 times) only while the role propagates."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        status, body = _post(ctx, url, key, skus)
        if not _settling(body) or time.monotonic() > deadline:
            return status, body
        time.sleep(min(2.0 ** attempt, 8.0))
    return status, body


def _stored(ddb, table, skus):
    """The skus a strongly consistent BatchGetItem still finds in the table."""
    found, pending = set(), {table: {"Keys": [{"sku": {"S": s}} for s in skus],
                                     "ConsistentRead": True}}
    for _ in range(6):
        page = ddb.batch_get_item(RequestItems=pending)
        found |= {row["sku"]["S"] for row in page["Responses"].get(table, [])}
        pending = page.get("UnprocessedKeys") or {}
        if not pending:
            return found
        time.sleep(1)
    raise AssertionError(f"BatchGetItem left keys unprocessed: {pending!r}")


def _fill(ddb, table, skus):
    for i in range(0, len(skus), LIMIT):
        pending = {table: [{"PutRequest": {"Item": {"sku": {"S": s}, "qty": {"N": "3"}}}}
                           for s in skus[i:i + LIMIT]]}
        for _ in range(6):
            pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
            if not pending:
                break
            time.sleep(1)
        assert not pending, f"seeding the table left writes unprocessed: {pending!r}"


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _shape(message):
    """The refusal message with the echoed key list and the per-request id masked."""
    masked = re.sub(r"Value '.*' at 'requestItems'", "Value '<keys>' at 'requestItems'", message,
                    flags=re.S)
    return re.sub(r"Request ID: [A-Za-z0-9-]+", "Request ID: <id>", masked)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL BatchDeleteItem mapping document naming 26 keys is refused and deletes nothing, while
    the same document with 25 keys deletes exactly those items, returning their keys in order.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-batch-delete-item.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-vbd-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-vbd-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:BatchWriteItem", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-vbd-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="Stock", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="purge",
                            dataSourceName="Stock",
                            requestMappingTemplate=REQUEST_VTL.replace("@@T@@", table),
                            responseMappingTemplate=RESPONSE_VTL.replace("@@T@@", table))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    skus = [f"sku-{n:02d}" for n in range(LIMIT + 1)]
    _fill(ddb, table, skus)
    assert _stored(ddb, table, skus) == set(skus), "the 26 seeded items are not all readable"

    # Until the role's grant reaches AppSync a one-key batch on an absent key is refused; once it
    # has, three answers in a row come back clean.
    streak = []

    def _probe():
        status, body = _post(ctx, url, key, ["never-stored"])
        streak.append(status == 200 and not body.get("errors"))
        return streak[-3:]

    _until(ctx, _probe, lambda s: s == [True, True, True], "three clean one-key batches")

    status, body = _purge(ctx, url, key, skus)
    assert status == 200, f"the 26-key batch answered HTTP {status}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the 26-key batch must carry exactly one error: {body!r}"
    got = (errors[0].get("errorType"), _shape(errors[0].get("message") or ""))
    want = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: Value '<keys>' at 'requestItems' failed to satisfy "
        "constraint: Map value must satisfy constraint: [Member must have length less than or "
        f"equal to {LIMIT}, Member must have length greater than or equal to 1] (Service: "
        "DynamoDb, Status Code: 400, Request ID: <id>) (SDK Attempt Count: 1)",
    )
    assert got == want, f"the 26-key refusal was {got!r}, expected {want!r}"
    assert (body.get("data") or {}).get("purge") is None, (
        f"the refused batch still returned keys: {body.get('data')!r}")
    left = _stored(ddb, table, skus)
    assert left == set(skus), f"the refused batch deleted {sorted(set(skus) - left)!r}"

    status, body = _purge(ctx, url, key, skus[:LIMIT])
    assert status == 200 and not body.get("errors"), f"the 25-key batch failed: {status} {body!r}"
    assert body["data"]["purge"] == [{"sku": s} for s in skus[:LIMIT]], (
        f"the 25-key batch must return its keys in request order, got {body['data']['purge']!r}")
    left = _stored(ddb, table, skus)
    assert left == {skus[-1]}, f"after the 25-key batch the table holds {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
