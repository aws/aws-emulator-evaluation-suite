"""appsync-transact-write-over-100-items-rejected-and-writes-none."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-write-over-100-items-rejected-and-writes-none"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """type Query {
  ping: String
}
type Mutation {
  storeAll(ids: [ID!]!, batch: String!): Int
}
schema {
  query: Query
  mutation: Mutation
}
"""
_STORE_ALL = "mutation S($ids: [ID!]!, $b: String!) { storeAll(ids: $ids, batch: $b) }"
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const writes = ctx.args.ids.map((id) => ({
    table: '%TABLE%',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk: id }),
    attributeValues: util.dynamodb.toMapValues({ batch: ctx.args.batch }),
  }));
  return { operation: 'TransactWriteItems', transactItems: writes };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.length;
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: what the run has left less a margin, never below a floor."""
    left = ctx.time_left()
    return min(cap, max(15.0, (left if left is not None else cap) - 45.0))


def _drop_table(ddb, name: str, budget: float) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(1, int(budget / 2))}
    )


def _drop_role(iam, name: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="transact-puts"),
        lambda: iam.delete_role(RoleName=name),
    ):
        _teardown(undo, "NoSuchEntity")()


def _schema_ready(ctx, appsync, api_id: str) -> None:
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"the schema build failed: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the schema build is still {state['status']!r}")
        time.sleep(2)


def _post(ctx, url: str, key: str, ids: list[str], batch: str) -> dict:
    resp = requests.post(
        url,
        json={"query": _STORE_ALL, "variables": {"ids": ids, "b": batch}},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]}"
    return resp.json()


def _post_once_role_usable(ctx, url: str, key: str, ids: list[str], batch: str) -> dict:
    """The first mutation, repeated while AppSync cannot yet assume the newly created role."""
    pause = 2.0
    for _ in range(8):
        body = _post(ctx, url, key, ids, batch)
        errs = body.get("errors") or []
        if not any("not authorized" in (e.get("message") or "").lower() for e in errs) and not any(
            e.get("errorType") == "Unauthorized" for e in errs
        ):
            return body
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


def _stored(ddb, table: str, batch: str) -> int:
    """How many items of ``batch`` the table holds, read consistently over every scan page."""
    total = 0
    kwargs = {
        "TableName": table,
        "ConsistentRead": True,
        "Select": "COUNT",
        "FilterExpression": "#b = :b",
        "ExpressionAttributeNames": {"#b": "batch"},
        "ExpressionAttributeValues": {":b": {"S": batch}},
    }
    while True:
        page = ddb.scan(**kwargs)
        total += page["Count"]
        if "LastEvaluatedKey" not in page:
            return total
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems resolver writes all of exactly 100 request items, while 101 items are
    refused with DynamoDB's length validation error and none of them is written.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-tx100-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: _drop_table(ddb, table, _wait_budget(ctx, 120.0)), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-tx100-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="transact-puts",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
            }
        ),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-tx100-"), authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = ctx.unique_name("sim2real_xsvc_tx100_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="storeAll",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("%TABLE%", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="storeAll"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id, description="transact limit")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    assert "GRAPHQL" in api["uris"], f"the API published no GRAPHQL address: {sorted(api['uris'])!r}"
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    full = _post_once_role_usable(ctx, url, key, [f"full-{i:03d}" for i in range(100)], "full")
    assert not full.get("errors"), f"a 100-item transaction answered errors: {full.get('errors')!r}"
    assert full["data"] == {"storeAll": 100}, f"a 100-item transaction reported {full['data']!r}"
    assert _stored(ddb, table, "full") == 100, (
        f"after a 100-item transaction the table holds {_stored(ddb, table, 'full')} of its items"
    )

    over = _post(ctx, url, key, [f"over-{i:03d}" for i in range(101)], "over")
    assert over.get("data") == {"storeAll": None}, f"the 101-item transaction returned data {over.get('data')!r}"
    errors = over.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for 101 items, got {errors!r}"
    # The message carries a per-request suffix naming the DynamoDB call and its request id.
    headline = (errors[0].get("message") or "").partition(" (Service: ")[0]
    got = (errors[0].get("errorType"), headline)
    expected = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    )
    assert got == expected, f"the 101-item transaction: expected {expected!r}, got {got!r}"
    assert _stored(ddb, table, "over") == 0, (
        f"the refused 101-item transaction still wrote {_stored(ddb, table, 'over')} items"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
