"""appsync-vtl-transact-write-template-without-operation-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-write-template-without-operation-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Key { pk: ID! }
type Query { ping: String }
type Mutation { stockPair(first: ID!, second: ID!): [Key] stockPairUnnamed(first: ID!, second: ID!): [Key] }
"""

# @@T@@ stands for the check's table name; @@OP@@ for the top-level operation line or nothing.
TRANSACT = """{
  "version": "2018-05-29",
  @@OP@@
  "transactItems": [
    {
      "table": "@@T@@",
      "operation": "PutItem",
      "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.first) },
      "attributeValues": { "shelf": $util.dynamodb.toDynamoDBJson("north") }
    },
    {
      "table": "@@T@@",
      "operation": "PutItem",
      "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.second) },
      "attributeValues": { "shelf": $util.dynamodb.toDynamoDBJson("south") }
    }
  ]
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.keys)"""

NAMED = "mutation M($a: ID!, $b: ID!) { stockPair(first: $a, second: $b) { pk } }"
UNNAMED = "mutation M($a: ID!, $b: ID!) { stockPairUnnamed(first: $a, second: $b) { pk } }"


def _ignoring(undo, *gone):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _cap(ctx, want_s):
    """A wait bound that never outlasts the check's remaining budget, with a 10 s floor."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 30.0))


def _post(url, key, query, variables, verify):
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _stored(ddb, table, pk):
    """The item's shelf as a strongly consistent GetItem reads it, or None when absent."""
    item = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    return None if item is None else item["shelf"]["S"]


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL TransactWriteItems request without its top-level operation field is refused and writes
    neither item, while the same request naming TransactWriteItems writes both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-twno-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag_list,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_ignoring(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-twno-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-twno-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignoring(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _cap(ctx, 120)
    while (status := gql.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < end, f"schema creation still {status!r} at the deadline"
        time.sleep(1.0)
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql.create_data_source(apiId=api_id, name="stock", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    variants = (("stockPair", '"operation": "TransactWriteItems",'), ("stockPairUnnamed", ""))
    for field, op_line in variants:
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="stock",
                            requestMappingTemplate=TRANSACT.replace("@@T@@", table).replace("@@OP@@", op_line),
                            responseMappingTemplate=RESPONSE)
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The refused request goes first, so nothing a later call wrote can be mistaken for its effect.
    body = _post(url, key, UNNAMED, {"a": "bolt", "b": "nut"}, ctx.http_verify)
    errors = body.get("errors") or []
    assert len(errors) == 1, f"a request without its operation must carry exactly one error: {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("MappingTemplate", "Value for field '$[operation]' not found.", ["stockPairUnnamed"])
    assert got == want, f"the refusal was {got!r}, expected {want!r}"
    assert body["data"]["stockPairUnnamed"] is None, (
        f"the refused request still returned keys: {body['data']['stockPairUnnamed']!r}")
    written = (_stored(ddb, table, "bolt"), _stored(ddb, table, "nut"))
    assert written == (None, None), f"the refused request wrote shelves {written!r}"

    # The data source role's grant reaches AppSync only once IAM has propagated it.
    end = time.monotonic() + _cap(ctx, 120)
    for attempt in range(10):
        body = _post(url, key, NAMED, {"a": "bolt", "b": "nut"}, ctx.http_verify)
        if not body.get("errors"):
            break
        assert time.monotonic() < end, f"the named request still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the named request failed after 10 attempts: {body!r}"
    assert body["data"]["stockPair"] == [{"pk": "bolt"}, {"pk": "nut"}], (
        f"TransactWriteItems returned keys {body['data']['stockPair']!r}")
    written = (_stored(ddb, table, "bolt"), _stored(ddb, table, "nut"))
    assert written == ("north", "south"), f"after the named request the table holds {written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
