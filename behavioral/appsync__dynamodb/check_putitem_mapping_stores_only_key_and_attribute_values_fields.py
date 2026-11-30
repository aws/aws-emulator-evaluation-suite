"""putitem-mapping-stores-only-key-and-attribute-values-fields."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "putitem-mapping-stores-only-key-and-attribute-values-fields"
GROUP = "item-composition"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Row {
  pk: String!
  sk: String!
  title: String
  qty: Int
  memo: String
}
type Query { row(pk: String!, sk: String!): Row }
type Mutation {
  putRow(pk: String!, sk: String!, title: String, qty: Int, memo: String): Row
  putBare(pk: String!, sk: String!, memo: String): Row
}
schema { query: Query mutation: Mutation }
"""

# memo is an argument of both mutations but is never placed in key or attributeValues.
PUT_ROW = """{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": {
    "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk),
    "sk": $util.dynamodb.toDynamoDBJson($ctx.args.sk)
  },
  "attributeValues": {
    "title": $util.dynamodb.toDynamoDBJson($ctx.args.title),
    "qty": $util.dynamodb.toDynamoDBJson($ctx.args.qty)
  }
}"""

PUT_BARE = """{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": {
    "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk),
    "sk": $util.dynamodb.toDynamoDBJson($ctx.args.sk)
  }
}"""

GET_ROW = """{
  "version": "2017-02-28",
  "operation": "GetItem",
  "key": {
    "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk),
    "sk": $util.dynamodb.toDynamoDBJson($ctx.args.sk)
  },
  "consistentRead": true
}"""

RESULT = "$util.toJson($ctx.result)"

PUT_ROW_DOC = (
    "mutation P($pk: String!, $sk: String!, $title: String, $qty: Int, $memo: String) "
    "{ putRow(pk: $pk, sk: $sk, title: $title, qty: $qty, memo: $memo) { pk sk title qty memo } }"
)
PUT_BARE_DOC = (
    "mutation B($pk: String!, $sk: String!, $memo: String) "
    "{ putBare(pk: $pk, sk: $sk, memo: $memo) { pk sk title qty memo } }"
)
ROW_DOC = "query R($pk: String!, $sk: String!) { row(pk: $pk, sk: $sk) { pk sk title qty memo } }"

_ROLE_LAG = ("Unauthorized", "is not authorized to perform", "Unable to assume role", "security token included")


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, inside what the runner leaves, never below 5."""
    left = ctx.time_left()
    return max(5.0, min(cap, (left if left is not None else cap) - 20.0))


def _gone(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gql(ctx, url: str, key: str, doc: str, variables: dict) -> dict:
    target, extra = ctx.endpoint_route(url)
    body = json.dumps({"query": doc, "variables": variables}).encode()
    req = urllib.request.Request(target, data=body, method="POST", headers=dict(extra))
    req.add_header("content-type", "application/json")
    req.add_header("x-api-key", key)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


def _gql_after_role(ctx, url: str, key: str, doc: str, variables: dict) -> dict:
    """Send once the data source role is usable; only a role-propagation error is resent."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    pause = 2.0
    for _ in range(10):
        answer = _gql(ctx, url, key, doc, variables)
        text = " ".join(
            f"{e.get('errorType')} {e.get('message')}" for e in answer.get("errors") or []
        )
        if not any(marker in text for marker in _ROLE_LAG) or time.monotonic() > deadline:
            return answer
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    return answer


def _stack(ctx):
    """A composite-key table, a role for AppSync to write it, and an API-key GraphQL API."""
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-rows-")
    arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    role = ctx.unique_name("sim2real-xsvc-rows-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
            "Resource": arn,
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="rows", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="rows"), "NoSuchEntity")
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-rows-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert state["status"] != "FAILED", f"schema was refused: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} at the deadline"
        time.sleep(2)

    source = "rows_" + ctx.unique_name("ds").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_gone(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
    ))
    for type_name, field, template in (
        ("Mutation", "putRow", PUT_ROW),
        ("Mutation", "putBare", PUT_BARE),
        ("Query", "row", GET_ROW),
    ):
        appsync.create_resolver(
            apiId=api_id, typeName=type_name, fieldName=field, dataSourceName=source,
            requestMappingTemplate=template, responseMappingTemplate=RESULT,
        )
        ctx.on_cleanup(_gone(
            lambda t=type_name, f=field: appsync.delete_resolver(
                apiId=api_id, typeName=t, fieldName=f
            ),
            "NotFoundException",
        ))
    return ddb, table, api["uris"]["GRAPHQL"], key


def _stored(ddb, table: str, pk: str, sk: str) -> dict:
    return ddb.get_item(
        TableName=table, Key={"pk": {"S": pk}, "sk": {"S": sk}}, ConsistentRead=True
    ).get("Item", {})


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutItem resolver writes an item made of its key and attributeValues and nothing else:
    an argument left out of both is not stored, and with no attributeValues the item is its key.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-putitem.html
    """
    ddb, table, url, key = _stack(ctx)
    pk = ctx.unique_name("p")
    title = ctx.unique_name("t")

    put = _gql_after_role(ctx, url, key, PUT_ROW_DOC,
                          {"pk": pk, "sk": "a", "title": title, "qty": 7, "memo": "unmapped"})
    assert not put.get("errors"), f"putRow was refused: {put!r}"

    raw = _stored(ddb, table, pk, "a")
    want = {"pk": {"S": pk}, "sk": {"S": "a"}, "title": {"S": title}, "qty": {"N": "7"}}
    assert raw == want, f"DynamoDB holds {raw!r}; expected exactly the key and attributeValues {want!r}"

    bare = _gql_after_role(ctx, url, key, PUT_BARE_DOC, {"pk": pk, "sk": "b", "memo": "unmapped"})
    assert not bare.get("errors"), f"putBare was refused: {bare!r}"
    assert bare["data"]["putBare"] == {
        "pk": pk, "sk": "b", "title": None, "qty": None, "memo": None
    }, f"putBare returned {bare['data']['putBare']!r}; expected only the key fields set"

    raw_bare = _stored(ddb, table, pk, "b")
    assert raw_bare == {"pk": {"S": pk}, "sk": {"S": "b"}}, (
        f"a PutItem with no attributeValues stored {raw_bare!r}; expected only the two key attributes"
    )

    read = _gql_after_role(ctx, url, key, ROW_DOC, {"pk": pk, "sk": "a"})
    assert not read.get("errors"), f"row query was refused: {read!r}"
    assert read["data"]["row"] == {
        "pk": pk, "sk": "a", "title": title, "qty": 7, "memo": None
    }, f"reading the first item back through AppSync gave {read['data']['row']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
