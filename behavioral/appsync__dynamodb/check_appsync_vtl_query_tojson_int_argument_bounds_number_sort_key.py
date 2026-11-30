"""appsync-vtl-query-tojson-int-argument-bounds-number-sort-key."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-query-tojson-int-argument-bounds-number-sort-key"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query {
  ranksAbove(owner: ID!, floor: Int!): [Int]
}
schema { query: Query }
"""
REQUEST = """{
  "version": "2018-05-29",
  "operation": "Query",
  "query": {
    "expression": "#o = :owner AND #r > :floor",
    "expressionNames": { "#o": "owner", "#r": "rank" },
    "expressionValues": {
      ":owner": $util.dynamodb.toDynamoDBJson($ctx.args.owner),
      ":floor": $util.dynamodb.toDynamoDBJson($ctx.args.floor)
    }
  },
  "consistentRead": true
}"""
RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
#set($ranks = [])
#foreach($row in $ctx.result.items)
  $util.qr($ranks.add($row.rank))
#end
$util.toJson($ranks)"""
QUERY = "query Q($o: ID!, $f: Int!) { ranksAbove(owner: $o, floor: $f) }"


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


def _ranks(ctx, url: str, api_key: str, owner: str, floor: int) -> dict:
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": QUERY, "variables": {"o": owner, "f": floor}},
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Query template whose expressionValues come from $util.dynamodb.toDynamoDBJson sends an
    Int argument as a DynamoDB number, so the sort-key bound compares numerically, not as text.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-query.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-qtj-")
    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"},
                              {"AttributeName": "rank", "AttributeType": "N"}],
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"},
                   {"AttributeName": "rank", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=labels,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE", 120, "table ACTIVE")

    owner, other = ctx.unique_name("own-a-"), ctx.unique_name("own-b-")
    # Chosen so a text comparison against "9" would keep 2 and drop 10, 25 and 100.
    rows = {owner: [2, 9, 10, 25, 100, -4], other: [50, 7]}
    for who, ranks in rows.items():
        for rank in ranks:
            ddb.put_item(TableName=table, Item={"owner": {"S": who}, "rank": {"N": str(rank)}})

    role = ctx.unique_name("sim2real-xsvc-qtj-r-")[:64]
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
        PolicyName="query-one-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:Query"],
                           "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-qtj-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: _drop_api(ctx, appsync, api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), 120, "schema build")
    assert state["status"] == "SUCCESS", f"schema build ended {state!r}"

    source = ctx.unique_name("qtj_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ranksAbove", dataSourceName=source,
        requestMappingTemplate=REQUEST, responseMappingTemplate=RESPONSE,
    )
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    first = _once_role_ready(ctx, lambda: _ranks(ctx, url, api_key, owner, 9))
    for who, floor, body in (
        (owner, 9, first),
        (owner, -5, None),
        (owner, 100, None),
        (other, 9, None),
    ):
        body = body or _once_role_ready(
            ctx, lambda: _ranks(ctx, url, api_key, who, floor)
        )
        want = sorted(r for r in rows[who] if r > floor)
        assert body == {"data": {"ranksAbove": want}}, (
            f"ranks above {floor} for one owner: expected {want!r} in numeric order, got {body!r}"
        )

    stored = ddb.query(
        TableName=table, ConsistentRead=True,
        KeyConditionExpression="#o = :o", ExpressionAttributeNames={"#o": "owner"},
        ExpressionAttributeValues={":o": {"S": owner}},
    )["Items"]
    assert sorted(int(i["rank"]["N"]) for i in stored) == sorted(rows[owner]), (
        f"the owner's rows read from DynamoDB are {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
