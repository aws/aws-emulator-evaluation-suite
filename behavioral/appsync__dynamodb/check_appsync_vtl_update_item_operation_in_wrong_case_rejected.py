"""appsync-vtl-update-item-operation-in-wrong-case-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-update-item-operation-in-wrong-case-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Gauge { pk: ID! reading: Int }
type Query { ping: String }
type Mutation { setReading(pk: ID!, reading: Int!): Gauge setReadingLower(pk: ID!, reading: Int!): Gauge }
"""

# @@OP@@ stands for the operation value the resolver sends.
UPDATE = """{
  "version": "2018-05-29",
  "operation": "@@OP@@",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "update": {
    "expression": "SET #r = :r",
    "expressionNames": { "#r": "reading" },
    "expressionValues": { ":r": $util.dynamodb.toDynamoDBJson($ctx.args.reading) }
  }
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""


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


def _post(url, key, field, reading, verify):
    query = f"mutation M($r: Int!) {{ {field}(pk: \"dial\", reading: $r) {{ pk reading }} }}"
    resp = requests.post(url, json={"query": query, "variables": {"r": reading}},
                         headers={"x-api-key": key}, timeout=30, verify=verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _reading(ddb, table):
    """The stored reading as a strongly consistent GetItem returns it."""
    item = ddb.get_item(TableName=table, Key={"pk": {"S": "dial"}}, ConsistentRead=True)["Item"]
    return int(item["reading"]["N"])


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL request whose operation is updateItem rather than the literal UpdateItem is refused and
    leaves the item as it was, while the same request spelled UpdateItem changes it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-updateitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-upwc-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag_list,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_ignoring(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.put_item(TableName=table, Item={"pk": {"S": "dial"}, "reading": {"N": "7"}})

    role = ctx.unique_name("sim2real-xsvc-upwc-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="update-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-upwc-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignoring(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _cap(ctx, 120)
    while (status := gql.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < end, f"schema creation still {status!r} at the deadline"
        time.sleep(1.0)
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql.create_data_source(apiId=api_id, name="gauges", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, op in (("setReading", "UpdateItem"), ("setReadingLower", "updateItem")):
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="gauges",
                            requestMappingTemplate=UPDATE.replace("@@OP@@", op),
                            responseMappingTemplate=RESPONSE)
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    body = _post(url, key, "setReadingLower", 42, ctx.http_verify)
    errors = body.get("errors") or []
    assert len(errors) == 1, f"a request with operation updateItem must carry exactly one error: {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("MappingTemplate", "Unsupported operation 'updateItem'.", ["setReadingLower"])
    assert got == want, f"the refusal was {got!r}, expected {want!r}"
    assert body["data"]["setReadingLower"] is None, (
        f"the refused request still returned an item: {body['data']['setReadingLower']!r}")
    assert _reading(ddb, table) == 7, f"the refused request changed the reading to {_reading(ddb, table)!r}"

    # The data source role's grant reaches AppSync only once IAM has propagated it.
    end = time.monotonic() + _cap(ctx, 120)
    for attempt in range(10):
        body = _post(url, key, "setReading", 42, ctx.http_verify)
        if not body.get("errors"):
            break
        assert time.monotonic() < end, f"the UpdateItem request still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the UpdateItem request failed after 10 attempts: {body!r}"
    assert body["data"]["setReading"] == {"pk": "dial", "reading": 42}, (
        f"UpdateItem returned {body['data']['setReading']!r}")
    assert _reading(ddb, table) == 42, f"after UpdateItem the stored reading is {_reading(ddb, table)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
