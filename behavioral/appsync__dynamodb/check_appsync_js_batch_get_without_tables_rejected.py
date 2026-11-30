"""appsync-js-batch-get-without-tables-rejected."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-get-without-tables-rejected"
GROUP = "js-dynamodb-batch"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { fetch(shape: String!, id: String!): [String] }
schema { query: Query }
"""

# shape picks the request object: one table, an empty tables map, or no tables field at all.
CODE = """import { util } from '@aws-appsync/utils';

const T = '@TABLE@';

export function request(ctx) {
  if (ctx.args.shape === 'missing') {
    return { operation: 'BatchGetItem' };
  }
  const tables = {};
  if (ctx.args.shape === 'one') {
    tables[T] = { keys: [util.dynamodb.toMapValues({ id: ctx.args.id })], consistentRead: true };
  }
  return { operation: 'BatchGetItem', tables: tables };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data[T].map((row) => (row ? row.label : null));
}
"""

FETCH = "query F($s: String!, $i: String!) { fetch(shape: $s, id: $i) }"


def _undo(fn, *gone: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget_s(ctx: Any, cap: float) -> float:
    """``cap`` seconds, held under what is left of the check's budget, never below a floor."""
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _table(ctx: Any, ddb: Any) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-bgtables-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, made["TableDescription"]["TableArn"]


def _role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role only AppSync may assume, granted BatchGetItem on the one table."""
    name = ctx.unique_name("sim2real-xsvc-bgtables-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:BatchGetItem"], "Resource": table_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-read", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-read"), "NoSuchEntity"))
    return arn


def _api(ctx: Any, appsync: Any, table: str, role_arn: str) -> tuple[str, str]:
    """An API-key GraphQL API whose fetch field runs the BatchGetItem handler on ``table``."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bgtables-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    limit = time.monotonic() + _budget_s(ctx, 120.0)
    status: dict = {}
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            break
        if status["status"] == "FAILED" or time.monotonic() > limit:
            raise AssertionError(f"the schema did not build: {status!r}")
        time.sleep(2)
    appsync.create_data_source(
        apiId=api_id,
        name="shelf",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="shelf"), "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="fetch",
        dataSourceName="shelf",
        kind="UNIT",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _undo(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="fetch"), "NotFoundException")
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    if "GRAPHQL" not in api.get("uris", {}):
        raise AssertionError(f"the API published no GRAPHQL address, only {sorted(api.get('uris', {}))!r}")
    return ctx.endpoint_url(api["uris"]["GRAPHQL"]), key


def _fetch(ctx: Any, url: str, key: str, shape: str, item_id: str) -> dict:
    answer = requests.post(
        url,
        json={"query": FETCH, "variables": {"s": shape, "i": item_id}},
        headers={"x-api-key": key},
        timeout=60,
        verify=ctx.http_verify,
    )
    assert answer.status_code == 200, f"GraphQL answered HTTP {answer.status_code}: {answer.text[:300]}"
    return answer.json()


def _fetch_once_role_usable(ctx: Any, url: str, key: str, shape: str, item_id: str) -> dict:
    """A query, sent again only while AppSync cannot yet use the fresh role."""
    limit = time.monotonic() + _budget_s(ctx, 90.0)
    body: dict = {}
    for attempt in range(8):
        body = _fetch(ctx, url, key, shape, item_id)
        text = json.dumps(body.get("errors") or []).lower()
        # A fresh role is unusable for a while: AppSync cannot assume it, or DynamoDB
        # does not yet accept the credentials it was issued.
        pending = any(s in text for s in ("unauthorized", "not authorized", "assume", "security token"))
        if not pending or time.monotonic() > limit:
            return body
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return body


def _refusal(body: dict) -> tuple:
    """The one GraphQL error's type and message, with the per-call suffix after " (Service: " cut."""
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message", "").partition(" (Service: ")[0]


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx: Any) -> None:
    """A BatchGetItem resolver request must name at least one table: with tables absent or empty
    the field is refused and returns no data, while the same request naming the table reads the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-get-item.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _table(ctx, ddb)
    role_arn = _role(ctx, iam, table_arn)
    url, key = _api(ctx, appsync, table, role_arn)
    ddb.put_item(TableName=table, Item={"id": {"S": "shelf-1"}, "label": {"S": "first shelf"}})

    found = _fetch_once_role_usable(ctx, url, key, "one", "shelf-1")
    assert not found.get("errors"), f"a BatchGetItem naming the table answered {found.get('errors')!r}"
    assert found["data"] == {"fetch": ["first shelf"]}, f"a BatchGetItem naming the table returned {found['data']!r}"

    missing = _fetch_once_role_usable(ctx, url, key, "missing", "shelf-1")
    assert missing.get("data") == {"fetch": None}, f"a BatchGetItem with no tables field returned {missing.get('data')!r}"
    got = _refusal(missing)
    want = ("Code", "BatchGetItem requires DynamoDB tables to be provided.")
    assert got == want, f"a BatchGetItem with no tables field: expected {want!r}, got {got!r}"

    empty = _fetch_once_role_usable(ctx, url, key, "empty", "shelf-1")
    assert empty.get("data") == {"fetch": None}, f"a BatchGetItem with an empty tables map returned {empty.get('data')!r}"
    got = _refusal(empty)
    want = ("Code", "BatchGetItem requires at least one DynamoDB table to be provided.")
    assert got == want, f"a BatchGetItem with an empty tables map: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
