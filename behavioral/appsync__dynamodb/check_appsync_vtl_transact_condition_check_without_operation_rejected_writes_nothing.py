"""appsync-vtl-transact-condition-check-without-operation-rejected-writes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-condition-check-without-operation-rejected-writes-nothing"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Mutation {
  admitNamed(gate: ID!, entry: ID!): Int
  admitUnnamed(gate: ID!, entry: ID!): Int
}
type Query { ping: String }
schema { query: Query mutation: Mutation }
"""
# __OP__ is replaced by the ConditionCheck item's operation line, or by nothing.
REQUEST = """{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "__TABLE__",
      __OP__"key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.gate) },
      "condition": {
        "expression": "attribute_exists(pk) AND #s = :open",
        "expressionNames": { "#s": "state" },
        "expressionValues": { ":open": { "S": "open" } }
      }
    },
    {
      "table": "__TABLE__",
      "operation": "PutItem",
      "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.entry) },
      "attributeValues": { "via": $util.dynamodb.toDynamoDBJson($ctx.args.gate) }
    }
  ]
}"""
RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.keys.size())"""
MUTATION = "mutation M($g: ID!, $e: ID!) { %s(gate: $g, entry: $e) }"


def _teardown(undo, *gone_codes: str):
    """Wrap ``undo`` so only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _bounded(ctx, cap_s: float) -> float:
    return max(5.0, min(cap_s, (ctx.time_left() or 300.0) - 30.0))


def _poll(ctx, read, ok, cap_s: float, label: str):
    """Read until ``ok(value)``; raise with the last value once the bounded budget is spent."""
    stop = time.monotonic() + _bounded(ctx, cap_s)
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} not reached; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _drop_api(ctx, appsync, api_id: str) -> None:
    """Delete the GraphQL API and wait for it to read as gone, so its role outlives it."""
    appsync.delete_graphql_api(apiId=api_id)

    def absent():
        try:
            appsync.get_graphql_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _poll(ctx, absent, bool, 60, f"deletion of API {api_id}")


def _mutate(ctx, url: str, api_key: str, field: str, gate: str, entry: str) -> dict:
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": MUTATION % field, "variables": {"g": gate, "e": entry}},
        headers={"x-api-key": api_key, "content-type": "application/json", **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL POST answered {resp.status_code}: {resp.text[:300]}"
    return resp.json()


def _role_not_ready(body: dict) -> bool:
    kinds = [str(e.get("errorType", "")) for e in body.get("errors") or []]
    return any("AccessDenied" in k or k == "Unauthorized" for k in kinds)


def _once_role_ready(ctx, send) -> dict:
    """Send until the new service role is usable: at most 10 attempts inside the time left."""
    stop = time.monotonic() + _bounded(ctx, 120)
    pause = 2.0
    for _ in range(10):
        body = send()
        if not _role_not_ready(body) or time.monotonic() >= stop:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


def _read(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A ConditionCheck item in a VTL TransactWriteItems request must carry "operation":
    without it the whole transaction is refused and its PutItem never reaches the table.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-tcc-")
    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=labels,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE", 120, "table ACTIVE")

    gate = ctx.unique_name("gate-")
    ddb.put_item(TableName=table, Item={"pk": {"S": gate}, "state": {"S": "open"}})

    role = ctx.unique_name("sim2real-xsvc-tcc-r-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        Tags=labels,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="transact-one-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["dynamodb:PutItem", "dynamodb:ConditionCheckItem"],
                           "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-tcc-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: _drop_api(ctx, appsync, api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), 120, "schema build")
    assert state["status"] == "SUCCESS", f"schema build ended {state!r}"

    source = ctx.unique_name("tcc_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    base = REQUEST.replace("__TABLE__", table)
    variants = (
        ("admitNamed", base.replace("__OP__", '"operation": "ConditionCheck",\n      ')),
        ("admitUnnamed", base.replace("__OP__", "")),
    )
    for field, template in variants:
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName=source,
            requestMappingTemplate=template, responseMappingTemplate=RESPONSE,
        )
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    admitted = ctx.unique_name("entry-ok-")
    named = _once_role_ready(ctx, lambda: _mutate(ctx, url, api_key, "admitNamed", gate, admitted))
    assert named == {"data": {"admitNamed": 2}}, (
        f"the transaction with a named ConditionCheck returned {named!r}, expected 2 keys"
    )
    assert _read(ddb, table, admitted) == {"pk": {"S": admitted}, "via": {"S": gate}}, (
        f"the admitted entry reads {_read(ddb, table, admitted)!r}"
    )

    refused = ctx.unique_name("entry-no-")
    unnamed = _mutate(ctx, url, api_key, "admitUnnamed", gate, refused)
    assert unnamed.get("data") == {"admitUnnamed": None}, (
        f"the transaction without the ConditionCheck operation returned {unnamed.get('data')!r}"
    )
    errors = unnamed.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    expected = ("MappingTemplate", "TransactWriteItem requires a DynamoDB table to be provided.")
    assert got == expected, f"the unnamed ConditionCheck: expected {expected!r}, got {got!r}"
    assert _read(ddb, table, refused) is None, (
        f"the refused transaction still wrote its PutItem: {_read(ddb, table, refused)!r}"
    )

    retried = _once_role_ready(
        ctx, lambda: _mutate(ctx, url, api_key, "admitNamed", gate, refused)
    )
    assert retried == {"data": {"admitNamed": 2}}, (
        f"the same entry through the named ConditionCheck returned {retried!r}"
    )
    assert _read(ddb, table, refused) == {"pk": {"S": refused}, "via": {"S": gate}}, (
        f"the entry written through the named ConditionCheck reads {_read(ddb, table, refused)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
