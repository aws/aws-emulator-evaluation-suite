"""vtl-transact-delete-without-condition-removes-item-beside-put."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-transact-delete-without-condition-removes-item-beside-put"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query mutation: Mutation }
type Slot { seat: ID }
type Query { noop: String }
type Mutation { move(release: ID!, claim: ID!, holder: String!): [Slot] }
"""

# @@T@@ becomes the check's table: one unconditioned DeleteItem, then one PutItem.
REQUEST_VTL = """{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "@@T@@",
      "operation": "DeleteItem",
      "key": { "seat": $util.dynamodb.toDynamoDBJson($ctx.args.release) }
    },
    {
      "table": "@@T@@",
      "operation": "PutItem",
      "key": { "seat": $util.dynamodb.toDynamoDBJson($ctx.args.claim) },
      "attributeValues": { "holder": $util.dynamodb.toDynamoDBJson($ctx.args.holder) }
    }
  ]
}
"""

RESPONSE_VTL = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.keys)
"""

MOVE = ("mutation M($r: ID!, $c: ID!, $h: String!) "
        "{ move(release: $r, claim: $c, holder: $h) { seat } }")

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


def _move(ctx, url, key, release, claim, holder):
    resp = requests.post(url, json={"query": MOVE,
                                    "variables": {"r": release, "c": claim, "h": holder}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    return resp.status_code, (resp.json() if resp.content else {})


def _settling(body):
    return any(any(m in (e.get("message") or "") for m in PROPAGATING)
               for e in body.get("errors") or [])


def _seat(ddb, table, seat):
    """The stored item for ``seat`` read strongly consistent, or None."""
    return ddb.get_item(TableName=table, Key={"seat": {"S": seat}},
                        ConsistentRead=True).get("Item")


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL TransactWriteItems DeleteItem with no condition deletes the stored item beside the put
    it commits with, and deleting a key that holds no item still commits the put.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-txdel-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        AttributeDefinitions=[{"AttributeName": "seat", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "seat", "KeyType": "HASH"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-txdel-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="transact", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:DeleteItem", "dynamodb:PutItem"],
            "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-txdel-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="Seats", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="move",
                            dataSourceName="Seats",
                            requestMappingTemplate=REQUEST_VTL.replace("@@T@@", table),
                            responseMappingTemplate=RESPONSE_VTL.replace("@@T@@", table))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    for seat, holder in (("seat-1a", "ana"), ("seat-9z", "bystander")):
        ddb.put_item(TableName=table, Item={"seat": {"S": seat}, "holder": {"S": holder},
                                            "row": {"N": "1"}})

    deadline = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        status, body = _move(ctx, url, key, "seat-1a", "seat-2b", "ana")
        if not _settling(body) or time.monotonic() > deadline:
            break
        time.sleep(min(2.0 ** attempt, 8.0))
    assert status == 200 and not body.get("errors"), (
        f"the transaction deleting seat-1a and claiming seat-2b failed: {status} {body!r}")
    assert body["data"]["move"] == [{"seat": "seat-1a"}, {"seat": "seat-2b"}], (
        f"the transaction must return its keys in request order, got {body['data']['move']!r}")

    assert _seat(ddb, table, "seat-1a") is None, (
        f"seat-1a is still stored after its unconditioned delete: {_seat(ddb, table, 'seat-1a')!r}")
    claimed = _seat(ddb, table, "seat-2b")
    assert claimed == {"seat": {"S": "seat-2b"}, "holder": {"S": "ana"}}, (
        f"seat-2b holds {claimed!r}, expected the put's two attributes")
    bystander = _seat(ddb, table, "seat-9z")
    assert bystander == {"seat": {"S": "seat-9z"}, "holder": {"S": "bystander"}, "row": {"N": "1"}}, (
        f"an item outside the transaction changed: {bystander!r}")

    # With no condition the delete holds no expectation of the item, so an absent key commits too.
    status, body = _move(ctx, url, key, "seat-1a", "seat-3c", "ana")
    assert status == 200 and not body.get("errors"), (
        f"deleting the already absent seat-1a beside a put failed: {status} {body!r}")
    assert body["data"]["move"] == [{"seat": "seat-1a"}, {"seat": "seat-3c"}], (
        f"the second transaction returned {body['data']['move']!r}")
    assert _seat(ddb, table, "seat-3c") == {"seat": {"S": "seat-3c"}, "holder": {"S": "ana"}}, (
        f"seat-3c was not written by the second transaction: {_seat(ddb, table, 'seat-3c')!r}")
    assert _seat(ddb, table, "seat-1a") is None, "seat-1a reappeared after the second transaction"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
