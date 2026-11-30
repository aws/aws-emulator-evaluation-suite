"""vtl-get-item-result-decodes-dynamodb-types-into-graphql-values."""
from __future__ import annotations

import base64
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-get-item-result-decodes-dynamodb-types-into-graphql-values"
GROUP = "type-system"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Sample {
  id: ID!
  title: String
  count: Int
  ratio: Float
  done: Boolean
  colors: [String]
  weights: [Float]
  blob: String
  mixed: AWSJSON
  nested: AWSJSON
}
type Query { sample(id: ID!): Sample }
schema { query: Query }
"""

REQUEST = """{
  "version": "2017-02-28",
  "operation": "GetItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "consistentRead": true
}"""

# AWSJSON fields carry the decoded list and map; AppSync serializes them as JSON text.
RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

QUERY = "query Q($id: ID!) { sample(id: $id) { id title count ratio done colors weights blob mixed nested } }"


def _tolerate_missing(undo, *codes: str):
    """Cleanup returning only on the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _seconds(ctx, spare: float = 30.0) -> float:
    left = ctx.time_left()
    return max(10.0, (left if left is not None else 300.0) - spare)


def _delete_table_and_wait(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(3, int(_seconds(ctx, 5.0) // 2))}
    )


def _delete_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _ask(ctx, url: str, key: str, item_id: str) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": QUERY, "variables": {"id": item_id}},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.json()


def _ask_after_role_settles(ctx, url: str, key: str, item_id: str) -> dict:
    """The first read, repeated only while the new service role cannot be assumed yet."""
    stop = time.monotonic() + min(120.0, _seconds(ctx))
    answer: dict = {}
    for attempt in range(8):
        answer = _ask(ctx, url, key, item_id)
        text = json.dumps(answer.get("errors") or []).lower()
        if "assume" not in text and "not authorized" not in text:
            return answer
        if time.monotonic() > stop:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return answer


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An item written straight to DynamoDB comes back through a GetItem resolver decoded: N as a
    number, BOOL as a boolean, SS and NS as lists, B as base64 text, L and M with each member decoded.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-typed-values-responses.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-decode-")
    role = ctx.unique_name("sim2real-xsvc-decode-role-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_missing(lambda: _delete_role(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _delete_table_and_wait(ctx, ddb, table))
    iam.put_role_policy(
        RoleName=role, PolicyName="sample-reads",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}]}),
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    item_id = ctx.unique_name("s-")
    count = len(item_id) * 3
    raw = item_id.encode()
    ddb.put_item(TableName=table, Item={
        "id": {"S": item_id},
        "title": {"S": "sensor"},
        "count": {"N": str(count)},
        "ratio": {"N": "0.25"},
        "done": {"BOOL": True},
        "colors": {"SS": ["red", "blue"]},
        "weights": {"NS": ["1.5", "3"]},
        "blob": {"B": raw},
        "mixed": {"L": [{"S": "a"}, {"N": "1"}, {"NULL": True}, {"BOOL": False}]},
        "nested": {"M": {"inner": {"M": {"n": {"N": "2"}}}, "tags": {"SS": ["x"]}}},
    })

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-decode-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_tolerate_missing(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = time.monotonic() + min(120.0, _seconds(ctx))
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < stop, f"schema creation did not finish: {state!r}"
        time.sleep(1.0)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {state!r}"

    appsync.create_data_source(
        apiId=api_id, name="samples", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="sample", dataSourceName="samples",
        requestMappingTemplate=REQUEST, responseMappingTemplate=RESPONSE,
    )

    answer = _ask_after_role_settles(ctx, api["uris"]["GRAPHQL"], key, item_id)
    assert "errors" not in answer, f"the sample query failed: {answer.get('errors')!r}"
    got = answer["data"]["sample"]
    assert got is not None, f"the query found no item: {answer!r}"

    flat = {k: got[k] for k in ("id", "title", "count", "ratio", "done", "blob")}
    want = {
        "id": item_id, "title": "sensor", "count": count, "ratio": 0.25, "done": True,
        "blob": base64.b64encode(raw).decode(),
    }
    assert flat == want, f"scalar attributes decoded as {flat!r}, expected {want!r}"
    assert sorted(got["colors"]) == ["blue", "red"], f"the string set decoded as {got['colors']!r}"
    assert sorted(got["weights"]) == [1.5, 3.0], f"the number set decoded as {got['weights']!r}"

    mixed = json.loads(got["mixed"])
    assert mixed == ["a", 1, None, False], f"the list decoded as {mixed!r}"
    nested = json.loads(got["nested"])
    assert nested == {"inner": {"n": 2}, "tags": ["x"]}, f"the map decoded as {nested!r}"

    missing = _ask(ctx, api["uris"]["GRAPHQL"], key, ctx.unique_name("absent-"))
    assert missing == {"data": {"sample": None}}, f"a key with no item answered {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
