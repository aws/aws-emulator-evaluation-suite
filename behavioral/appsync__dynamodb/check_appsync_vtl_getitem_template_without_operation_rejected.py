"""appsync-vtl-getitem-template-without-operation-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-getitem-template-without-operation-rejected"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Note { pk: ID! body: String }
type Query {
  readNamed(pk: ID!): Note
  readUnnamed(pk: ID!): Note
}
schema { query: Query }
"""
NAMED_REQUEST = """{
  "version": "2018-05-29",
  "operation": "GetItem",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "consistentRead": true
}"""
UNNAMED_REQUEST = """{
  "version": "2018-05-29",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "consistentRead": true
}"""
RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""
QUERY = "query Q($k: ID!) { %s(pk: $k) { pk body } }"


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


def _ask(ctx, url: str, api_key: str, field: str, pk: str) -> dict:
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": QUERY % field, "variables": {"k": pk}},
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


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A VTL request template for a DynamoDB data source must name its operation: the same
    GetItem template without "operation" is refused at query time while the named one reads the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-getitem.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-gio-")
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

    pk = ctx.unique_name("note-")
    body_text = f"body of {pk}"
    ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "body": {"S": body_text}})

    role = ctx.unique_name("sim2real-xsvc-gio-r-")[:64]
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
        PolicyName="read-one-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem"],
                           "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-gio-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: _drop_api(ctx, appsync, api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), 120, "schema build")
    assert state["status"] == "SUCCESS", f"schema build ended {state!r}"

    source = ctx.unique_name("gio_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    for field, template in (("readNamed", NAMED_REQUEST), ("readUnnamed", UNNAMED_REQUEST)):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName=source,
            requestMappingTemplate=template, responseMappingTemplate=RESPONSE,
        )
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    named = _once_role_ready(ctx, lambda: _ask(ctx, url, api_key, "readNamed", pk))
    assert "errors" not in named, f"the named GetItem reported errors: {named.get('errors')!r}"
    assert named["data"] == {"readNamed": {"pk": pk, "body": body_text}}, (
        f"the named GetItem returned {named['data']!r}"
    )

    unnamed = _ask(ctx, url, api_key, "readUnnamed", pk)
    assert unnamed.get("data") == {"readUnnamed": None}, (
        f"the template without an operation returned data {unnamed.get('data')!r}"
    )
    errors = unnamed.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    expected = ("MappingTemplate", "Value for field '$[operation]' not found.")
    assert got == expected, f"the template without an operation: expected {expected!r}, got {got!r}"
    assert errors[0].get("path") == ["readUnnamed"], f"the error names path {errors[0].get('path')!r}"

    stored = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    assert stored == {"pk": {"S": pk}, "body": {"S": body_text}}, (
        f"the item read back from DynamoDB is {stored!r}"
    )

    again = _once_role_ready(ctx, lambda: _ask(ctx, url, api_key, "readNamed", pk))
    assert again == {"data": {"readNamed": {"pk": pk, "body": body_text}}}, (
        f"the named GetItem after the refusal returned {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
