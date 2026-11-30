"""vtl-transact-write-two-operations-on-one-item-rejected-writes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-transact-write-two-operations-on-one-item-rejected-writes-nothing"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { ping: String }
type Mutation { saveTwo(first: ID!, second: ID!, note: String!): [String] }
schema { query: Query mutation: Mutation }
"""

# Both request items write the same table; the client picks the two partition keys.
REQUEST = """{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "__TABLE__",
      "operation": "PutItem",
      "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.first) },
      "attributeValues": { "note": $util.dynamodb.toDynamoDBJson($ctx.args.note) }
    },
    {
      "table": "__TABLE__",
      "operation": "PutItem",
      "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.second) },
      "attributeValues": { "note": $util.dynamodb.toDynamoDBJson($ctx.args.note) }
    }
  ]
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
#set($written = [])
#foreach($k in $ctx.result.keys)
  $util.qr($written.add($k.pk))
#end
$util.toJson($written)"""

MUTATION = "mutation W($a: ID!, $b: ID!, $n: String!) { saveTwo(first: $a, second: $b, note: $n) }"


def _swallow_missing(undo, *codes: str):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _budget(ctx, reserve: float = 30.0) -> float:
    left = ctx.time_left()
    return max(10.0, (left if left is not None else 300.0) - reserve)


def _drop_table(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    tries = int(max(5.0, _budget(ctx, 5.0)) // 2)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(3, tries)}
    )


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _post(ctx, url: str, key: str, variables: dict) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": MUTATION, "variables": variables},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.json()


def _first_call(ctx, url: str, key: str, variables: dict) -> dict:
    """The first mutation, resent only while the freshly made service role cannot be assumed yet."""
    stop = time.monotonic() + min(120.0, _budget(ctx))
    answer: dict = {}
    for attempt in range(8):
        answer = _post(ctx, url, key, variables)
        blob = json.dumps(answer.get("errors") or []).lower()
        if "assume" not in blob and "not authorized" not in blob:
            return answer
        if time.monotonic() > stop:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return answer


def _item(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _lead(message: str) -> str:
    """The message up to the per-call suffix that names the DynamoDB request id."""
    cut = message.find(" (Service:")
    return message if cut < 0 else message[:cut]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems resolver whose two request items target the same item is refused by
    DynamoDB's transaction rules and writes nothing, while distinct keys commit both items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-txw-")
    role = ctx.unique_name("sim2real-xsvc-txw-role-")
    label = ctx.unique_name("n-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: _drop_role(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _drop_table(ctx, ddb, table))
    iam.put_role_policy(
        RoleName=role, PolicyName="transact-puts",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}]}),
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txw-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_swallow_missing(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = time.monotonic() + min(120.0, _budget(ctx))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < stop, f"schema creation never finished: {status!r}"
        time.sleep(1.0)
    assert status["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="pairs", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="saveTwo", dataSourceName="pairs",
        requestMappingTemplate=REQUEST.replace("__TABLE__", table),
        responseMappingTemplate=RESPONSE,
    )
    url = api["uris"]["GRAPHQL"]

    a, b = ctx.unique_name("a-"), ctx.unique_name("b-")
    ok = _first_call(ctx, url, key, {"a": a, "b": b, "n": label})
    assert "errors" not in ok, f"two distinct keys should commit, got errors {ok.get('errors')!r}"
    assert ok["data"]["saveTwo"] == [a, b], (
        f"the transaction should return the keys in request order {[a, b]!r}, got {ok['data']!r}"
    )
    for pk in (a, b):
        got = _item(ddb, table, pk)
        assert got == {"pk": {"S": pk}, "note": {"S": label}}, f"item {pk!r} in DynamoDB is {got!r}"

    dup = ctx.unique_name("dup-")
    refused = _post(ctx, url, key, {"a": dup, "b": dup, "n": label})
    errors = refused.get("errors") or []
    assert refused.get("data") == {"saveTwo": None}, f"a refused transaction returned data {refused!r}"
    assert len(errors) == 1, f"expected one GraphQL error for the duplicate key, got {errors!r}"
    got = (errors[0].get("errorType"), _lead(errors[0].get("message", "")))
    assert got == (
        "DynamoDB:DynamoDbException",
        "Transaction request cannot include multiple operations on one item",
    ), f"two request items on one key were answered with {got!r}"
    assert _item(ddb, table, dup) is None, "the refused transaction still wrote its item"

    other = ctx.unique_name("c-")
    again = _post(ctx, url, key, {"a": dup, "b": other, "n": label})
    assert "errors" not in again, f"the same key beside a distinct one should commit: {again!r}"
    assert again["data"]["saveTwo"] == [dup, other], f"second commit returned {again['data']!r}"
    for pk in (dup, other):
        got = _item(ddb, table, pk)
        assert got == {"pk": {"S": pk}, "note": {"S": label}}, f"item {pk!r} in DynamoDB is {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
