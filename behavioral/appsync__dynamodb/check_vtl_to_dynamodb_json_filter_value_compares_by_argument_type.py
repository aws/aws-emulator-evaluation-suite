"""vtl-to-dynamodb-json-filter-value-compares-by-argument-type."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-to-dynamodb-json-filter-value-compares-by-argument-type"
GROUP = "dynamodb-filter"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Crate {
  pk: ID!
  qty: Int
  colour: String
}
type Query { crates(colour: String!, above: Int!): [Crate] }
schema { query: Query }
"""

_CRATES = "query C($c: String!, $a: Int!) { crates(colour: $c, above: $a) { pk qty colour } }"

_REQUEST_TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "Scan",
  "consistentRead": true,
  "filter": {
    "expression": "#c = :c AND #q > :q",
    "expressionNames": { "#c": "colour", "#q": "qty" },
    "expressionValues": {
      ":c": $util.dynamodb.toDynamoDBJson($ctx.args.colour),
      ":q": $util.dynamodb.toDynamoDBJson($ctx.args.above)
    }
  }
}"""

_RESPONSE_TEMPLATE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.items)"""

# Numerically 10 and 100 exceed 9; compared as strings, neither "10" nor "100" sorts above "9".
_ROWS = [
    ("c-02", 2, "red"),
    ("c-09", 9, "red"),
    ("c-10", 10, "red"),
    ("c-100", 100, "red"),
    ("c-50", 50, "blue"),
]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, held under what the runner has left, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="scan-table")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _schema_ready(ctx, appsync, api_id: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"the schema did not build: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the schema build was still {state['status']!r} at the deadline")
        time.sleep(2)


def _ask(ctx, url: str, api_key: str, colour: str, above: int) -> dict:
    target, headers = ctx.endpoint_route(url)
    reply = requests.post(
        target,
        json={"query": _CRATES, "variables": {"c": colour, "a": above}},
        headers={"x-api-key": api_key, **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _role_not_ready(body: dict) -> bool:
    """True for the answers AppSync gives while its new service role is not yet usable."""
    for err in body.get("errors") or []:
        kind = err.get("errorType") or ""
        text = err.get("message") or ""
        if kind == "Unauthorized" and "assume role" in text:
            return True
        if kind.startswith("DynamoDB:") and ("security token" in text or "not authorized" in text):
            return True
    return False


def _ask_once_role_works(ctx, url: str, api_key: str, colour: str, above: int) -> dict:
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause = 2.0
    for _ in range(10):
        body = _ask(ctx, url, api_key, colour, above)
        if not _role_not_ready(body) or time.monotonic() > deadline:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _matches(body: dict) -> list:
    assert not body.get("errors"), f"the query reported errors: {body.get('errors')!r}"
    rows = (body.get("data") or {}).get("crates")
    assert isinstance(rows, list), f"the query returned no list: {body!r}"
    return sorted((r["pk"], r["qty"], r["colour"]) for r in rows)


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """$util.dynamodb.toDynamoDBJson types a filter's expressionValues from the GraphQL argument:
    an Int compares as a DynamoDB number and a String as a string.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-filter.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/dynamodb-helpers-in-util-dynamodb.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-vtlf-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for pk, qty, colour in _ROWS:
        ddb.put_item(TableName=table, Item={
            "pk": {"S": pk}, "qty": {"N": str(qty)}, "colour": {"S": colour},
        })

    role = ctx.unique_name("sim2real-xsvc-vtlf-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="scan-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:Scan", "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-vtlf-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "crates_" + ctx.unique_name("t").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="crates",
        dataSourceName=source,
        requestMappingTemplate=_REQUEST_TEMPLATE,
        responseMappingTemplate=_RESPONSE_TEMPLATE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="crates"),
        "NotFoundException",
    ))
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real vtl filter")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"
    ))
    url = (api.get("uris") or {}).get("GRAPHQL")
    assert url, f"the API published no GRAPHQL address: {api.get('uris')!r}"

    red_above_nine = _matches(_ask_once_role_works(ctx, url, api_key, "red", 9))
    assert red_above_nine == [("c-10", 10, "red"), ("c-100", 100, "red")], (
        f"red crates above 9 were {red_above_nine!r}; a numeric compare keeps 10 and 100 only"
    )

    red_above_one = _matches(_ask(ctx, url, api_key, "red", 1))
    assert red_above_one == [
        ("c-02", 2, "red"), ("c-09", 9, "red"), ("c-10", 10, "red"), ("c-100", 100, "red"),
    ], f"red crates above 1 were {red_above_one!r}"

    blue_above_nine = _matches(_ask(ctx, url, api_key, "blue", 9))
    assert blue_above_nine == [("c-50", 50, "blue")], (
        f"blue crates above 9 were {blue_above_nine!r}; the string value must select colour"
    )

    none_left = _matches(_ask(ctx, url, api_key, "red", 100))
    assert none_left == [], f"red crates above 100 were {none_left!r}, expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
