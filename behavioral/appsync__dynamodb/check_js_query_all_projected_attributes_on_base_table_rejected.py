"""js-query-all-projected-attributes-on-base-table-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-query-all-projected-attributes-on-base-table-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

INDEX = "by-courier"

TYPES = """
type Delivery { route: ID! stop: Int! courier: String parcel: String signedBy: String }
type Query {
  onIndex(courier: String!): [Delivery]
  onTable(route: ID!): [Delivery]
  wholeTable(route: ID!): [Delivery]
}
schema { query: Query }
"""

# onIndex and onTable both select ALL_PROJECTED_ATTRIBUTES; wholeTable selects ALL_ATTRIBUTES.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const field = ctx.info.fieldName;
  if (field === 'onIndex') {
    return {
      operation: 'Query',
      index: '%s',
      select: 'ALL_PROJECTED_ATTRIBUTES',
      query: { expression: 'courier = :c',
               expressionValues: util.dynamodb.toMapValues({ ':c': ctx.args.courier }) },
    };
  }
  return {
    operation: 'Query',
    select: field === 'onTable' ? 'ALL_PROJECTED_ATTRIBUTES' : 'ALL_ATTRIBUTES',
    query: { expression: 'route = :r',
             expressionValues: util.dynamodb.toMapValues({ ':r': ctx.args.route }) },
  };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
""" % INDEX

ROUTE = "rt-north"
COURIER = "courier-ada"
DELIVERIES = [
    {"route": ROUTE, "stop": 1, "courier": COURIER, "parcel": "box-12", "signedBy": "Wren"},
    {"route": ROUTE, "stop": 2, "courier": COURIER, "parcel": "tube-3", "signedBy": "Okafor"},
]


def _teardown(undo, *gone):
    """A cleanup running ``undo``; only the resource's own not-found codes are swallowed."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _until(ctx, want_s):
    """A monotonic deadline ``want_s`` ahead, inside what the check has left."""
    left = ctx.time_left()
    if left is not None:
        want_s = max(10.0, min(want_s, left - 40.0))
    return time.monotonic() + want_s


def _query(ctx, url, key, field, arg, value):
    """One API-key GraphQL query; the decoded body."""
    doc = "query Q($v: %s!) { %s(%s: $v) { route stop courier parcel signedBy } }" % (
        "ID" if arg == "route" else "String", field, arg)
    resp = requests.post(url, json={"query": doc, "variables": {"v": value}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"{field} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _rows(body, field):
    rows = (body.get("data") or {}).get(field)
    assert isinstance(rows, list), f"{field} returned no item list: {body!r}"
    return sorted(rows, key=lambda r: r["stop"])


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS Query selecting ALL_PROJECTED_ATTRIBUTES without an index is refused; through a
    keys-only index it returns only the key attributes, and ALL_ATTRIBUTES on the table returns all.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-query.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-delivery-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "route", "AttributeType": "S"},
                              {"AttributeName": "stop", "AttributeType": "N"},
                              {"AttributeName": "courier", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "route", "KeyType": "HASH"},
                   {"AttributeName": "stop", "KeyType": "RANGE"}],
        GlobalSecondaryIndexes=[{
            "IndexName": INDEX,
            "KeySchema": [{"AttributeName": "courier", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for d in DELIVERIES:
        ddb.put_item(TableName=table, Item={
            "route": {"S": d["route"]}, "stop": {"N": str(d["stop"])},
            "courier": {"S": d["courier"]}, "parcel": {"S": d["parcel"]},
            "signedBy": {"S": d["signedBy"]}})

    role = ctx.unique_name("sim2real-xsvc-deliveryrole-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="query-deliveries", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Query",
            "Resource": [table_arn, f"{table_arn}/index/{INDEX}"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="query-deliveries"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-deliveryapi-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=TYPES.encode())
    until = _until(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < until, f"schema creation was still {state!r} at the deadline"
        time.sleep(2)
    assert state == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="deliveries", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field in ("onIndex", "onTable", "wholeTable"):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="deliveries", code=_CODE,
                                runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    # Control: ALL_ATTRIBUTES on the table returns every attribute, retried while the role propagates.
    until = _until(ctx, 120.0)
    pause = 1.0
    for _ in range(10):
        body = _query(ctx, url, key, "wholeTable", "route", ROUTE)
        words = " ".join(e.get("message") or "" for e in body.get("errors") or [])
        if not any(w in words for w in ("assume", "not authorized", "security token")):
            break
        assert time.monotonic() < until, f"the data source role never became usable: {body!r}"
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    assert not body.get("errors") and _rows(body, "wholeTable") == DELIVERIES, (
        f"the ALL_ATTRIBUTES table Query answered {body!r}")

    # Through the keys-only index the same select returns the table and index keys alone.
    keys_only = [dict(d, parcel=None, signedBy=None) for d in DELIVERIES]
    until = _until(ctx, 90.0)
    while True:
        body = _query(ctx, url, key, "onIndex", "courier", COURIER)
        if not body.get("errors") and _rows(body, "onIndex") == keys_only:
            break
        assert time.monotonic() < until, f"the index Query never returned {keys_only!r}: {body!r}"
        time.sleep(1.5)

    body = _query(ctx, url, key, "onTable", "route", ROUTE)
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the base-table Query carried {len(errors)} errors: {body!r}"
    # DynamoDB's own message, without the client wrapper AppSync appends (service, request id).
    message = (errors[0].get("message") or "").split(" (Service: ", 1)[0]
    got = (errors[0].get("errorType"), message, errors[0].get("path"))
    want = ("DynamoDB:DynamoDbException",
            "1 validation error detected: ALL_PROJECTED_ATTRIBUTES can be used only when Querying "
            "using an IndexName",
            ["onTable"])
    assert got == want, f"the base-table Query was refused as {got!r}, expected {want!r}"
    assert (body.get("data") or {}).get("onTable") is None, (
        f"the refused Query still returned items: {body.get('data')!r}")

    # The stored items keep every attribute the index left out.
    stored = ddb.get_item(TableName=table, Key={"route": {"S": ROUTE}, "stop": {"N": "2"}},
                          ConsistentRead=True).get("Item") or {}
    assert stored.get("signedBy") == {"S": "Okafor"} and stored.get("parcel") == {"S": "tube-3"}, (
        f"the second delivery reads {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
