"""appsync-transact-get-missing-middle-key-keeps-its-position."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-get-missing-middle-key-keeps-its-position"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { trio(a: ID!, b: ID!, c: ID!): AWSJSON }
schema { query: Query }
"""

TRIO = "query T($a: ID!, $b: ID!, $c: ID!) { trio(a: $a, b: $b, c: $c) }"

# A plain TransactGetItems request object: no module helper and no projection.
CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'TransactGetItems',
    transactItems: [ctx.args.a, ctx.args.b, ctx.args.c].map((id) => ({
      table: TABLE,
      key: util.dynamodb.toMapValues({ pk: id }),
    })),
  };
}

export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { failure: failure, result: ctx.result === undefined ? null : ctx.result };
}
"""


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _drop_inline_policy(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="trio-table")


def _deadline(ctx, want_s: float) -> float:
    """A monotonic deadline of ``want_s`` seconds, never past the check's own budget, floor 20 s."""
    return time.monotonic() + max(20.0, min(want_s, (ctx.time_left() or 300.0) - 30.0))


def _schema_ready(ctx, appsync, api_id: str) -> None:
    until = _deadline(ctx, 150)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"the schema did not build: {state!r}"
        assert time.monotonic() < until, f"the schema build stayed {state['status']!r}"
        time.sleep(2)


def _trio(ctx, url: str, api_key: str, a: str, b: str, c: str) -> dict:
    """The decoded ``trio`` answer: ``{"failure": ..., "result": ...}``."""
    target, headers = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": TRIO, "variables": {"a": a, "b": b, "c": c}},
        headers={"x-api-key": api_key, **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    body = resp.json()
    assert not body.get("errors"), f"the trio query carried GraphQL errors: {body!r}"
    return json.loads(body["data"]["trio"])


def _first_trio(ctx, url: str, api_key: str, *ids) -> dict:
    """The first read, repeated while AppSync cannot yet assume the new role."""
    until = _deadline(ctx, 120)
    pause = 1.0
    for _ in range(10):
        got = _trio(ctx, url, api_key, *ids)
        failure = got.get("failure") or {}
        if failure.get("type") != "Unauthorized" or time.monotonic() > until:
            return got
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return got


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactGetItems request whose middle key names no item still succeeds: the result keeps
    one slot per request item in request order, and the absent key's slot holds no attributes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-trio-")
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

    role = ctx.unique_name("sim2real-xsvc-trio-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="trio-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_inline_policy(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-trio-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="triotable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="triotable"), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="trio",
        dataSourceName="triotable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE.replace("TABLE", json.dumps(table)),
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="trio"),
        "NotFoundException",
    ))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"
    ))
    assert "GRAPHQL" in api.get("uris", {}), f"the API published no GraphQL address: {api.get('uris')!r}"
    url = api["uris"]["GRAPHQL"]

    ddb.put_item(TableName=table, Item={"pk": {"S": "k-first"}, "qty": {"N": "4"}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "k-third"}, "tag": {"S": "blue"}})

    got = _first_trio(ctx, url, api_key, "k-first", "k-absent", "k-third")
    assert got["failure"] is None, f"a read with one absent key was refused: {got!r}"
    result = got["result"]
    assert result["cancellationReasons"] is None, (
        f"a committed read reported cancellation reasons {result!r}"
    )
    assert result["items"] == [
        {"pk": "k-first", "qty": 4},
        {},
        {"pk": "k-third", "tag": "blue"},
    ], f"the three slots, the middle key never written, were {result['items']!r}"

    # Writing the absent key fills exactly its slot on the next read.
    ddb.put_item(TableName=table, Item={"pk": {"S": "k-absent"}, "qty": {"N": "9"}})
    after = _trio(ctx, url, api_key, "k-first", "k-absent", "k-third")
    assert after["failure"] is None, f"the read after the write was refused: {after!r}"
    assert after["result"]["items"] == [
        {"pk": "k-first", "qty": 4},
        {"pk": "k-absent", "qty": 9},
        {"pk": "k-third", "tag": "blue"},
    ], f"the three slots after writing the middle key were {after['result']['items']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
