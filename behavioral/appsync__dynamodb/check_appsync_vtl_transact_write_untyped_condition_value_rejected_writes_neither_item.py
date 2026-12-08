"""appsync-vtl-transact-write-untyped-condition-value-rejected-writes-neither-item."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-write-untyped-condition-value-rejected-writes-neither-item"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query mutation: Mutation }
type Query { up: String }
type Mutation {
  stack(top: ID!, base: ID!): [String]
  stackBare(top: ID!, base: ID!): [String]
}
"""

# %TABLE% is the check's table; %CAP% the value bound to :cap in the second item's condition.
REQUEST = """{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "%TABLE%",
      "operation": "PutItem",
      "key": { "crate": $util.dynamodb.toDynamoDBJson($ctx.args.top) },
      "attributeValues": { "layer": $util.dynamodb.toDynamoDBJson(2) }
    },
    {
      "table": "%TABLE%",
      "operation": "PutItem",
      "key": { "crate": $util.dynamodb.toDynamoDBJson($ctx.args.base) },
      "attributeValues": { "layer": $util.dynamodb.toDynamoDBJson(1) },
      "condition": {
        "expression": "attribute_not_exists(crate) OR layer < :cap",
        "expressionValues": { ":cap": %CAP% }
      }
    }
  ]
}"""

RESULT = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
#set($out = [])
#foreach($k in $ctx.result.keys)
  $util.qr($out.add($k.crate))
#end
$util.toJson($out)"""

TYPED = "mutation S($t: ID!, $b: ID!) { stack(top: $t, base: $b) }"
BARE = "mutation S($t: ID!, $b: ID!) { stackBare(top: $t, base: $b) }"


def _forgiving(fn, *absent):
    """Teardown around ``fn``: a not-found code in ``absent`` is done, any other error raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _allow(ctx, want_s):
    """A bound of ``want_s`` that stays inside the check's remaining time, 10 s at least."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 30.0))


def _post(ctx, url, key, query, variables):
    """POST a GraphQL mutation with the API key and return the parsed body."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"GraphQL gave HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _layer(ddb, table, crate):
    """The crate's stored layer as a raw attribute value, None when no item exists."""
    item = ddb.get_item(TableName=table, Key={"crate": {"S": crate}}, ConsistentRead=True).get("Item")
    return None if item is None else item["layer"]


def _purge_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL TransactWriteItems whose second item's condition binds an untyped expression value is
    refused whole: the well-formed first item is not written either, and the typed value writes both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-twuc-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "crate", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "crate", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_forgiving(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-twuc-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_forgiving(lambda: _purge_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="crate-writes", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:ConditionCheckItem"],
                       "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-twuc-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_forgiving(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _allow(ctx, 120)
    while (state := appsync.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < deadline, f"schema creation still {state!r} at the deadline"
        time.sleep(1.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="crates", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, cap in (("stack", '{ "N": 5 }'), ("stackBare", "5")):
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="crates",
            requestMappingTemplate=REQUEST.replace("%TABLE%", table).replace("%CAP%", cap),
            responseMappingTemplate=RESULT)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Retried only until AppSync can use the data source role granted moments ago.
    deadline = time.monotonic() + _allow(ctx, 120)
    for attempt in range(10):
        body = _post(ctx, url, key, TYPED, {"t": "c-a", "b": "c-b"})
        if not body.get("errors"):
            break
        assert time.monotonic() < deadline, f"the typed transaction still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the typed transaction failed after 10 attempts: {body!r}"
    assert body["data"]["stack"] == ["c-a", "c-b"], f"the typed transaction returned {body['data']!r}"
    layers = (_layer(ddb, table, "c-a"), _layer(ddb, table, "c-b"))
    assert layers == ({"N": "2"}, {"N": "1"}), f"after the typed transaction the layers are {layers!r}"

    body = _post(ctx, url, key, BARE, {"t": "c-c", "b": "c-d"})
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the untyped condition value must carry exactly one error: {body!r}"
    seen = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    expected = ("MappingTemplate",
                "Expected JSON object for attribute value "
                "'$[transactItems][1][condition][expressionValues][:cap]' but got 'NUMBER' instead.",
                ["stackBare"])
    assert seen == expected, f"the refusal was {seen!r}, expected {expected!r}"
    assert body["data"]["stackBare"] is None, f"the refused transaction returned {body['data']['stackBare']!r}"
    layers = (_layer(ddb, table, "c-c"), _layer(ddb, table, "c-d"))
    assert layers == (None, None), f"the refused transaction wrote layers {layers!r}"

    body = _post(ctx, url, key, TYPED, {"t": "c-c", "b": "c-d"})
    assert not body.get("errors"), f"the typed transaction on the refused crates was refused: {body!r}"
    layers = (_layer(ddb, table, "c-c"), _layer(ddb, table, "c-d"))
    assert layers == ({"N": "2"}, {"N": "1"}), f"the typed transaction on the refused crates wrote {layers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
