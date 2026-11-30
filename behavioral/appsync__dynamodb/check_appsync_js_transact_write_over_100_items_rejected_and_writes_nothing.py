"""appsync-js-transact-write-over-100-items-rejected-and-writes-nothing."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-over-100-items-rejected-and-writes-nothing"
GROUP = "js-dynamodb-transactions"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { noop: String }
type Mutation { stageRows(batch: String!, rows: [String!]!): Int }
schema { query: Query mutation: Mutation }
"""

# Every row becomes one PutItem request item of a single TransactWriteItems call.
HANDLER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const batch = ctx.args.batch;
  return {
    operation: 'TransactWriteItems',
    transactItems: ctx.args.rows.map((row) => ({
      table: '@TABLE@',
      operation: 'PutItem',
      key: util.dynamodb.toMapValues({ batch: batch, row: row }),
      attributeValues: util.dynamodb.toMapValues({ staged: true }),
    })),
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.length;
}
"""

STAGE = "mutation S($b: String!, $r: [String!]!) { stageRows(batch: $b, rows: $r) }"

LIMIT_MESSAGE = (
    "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)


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


def _make_table(ctx: Any, ddb: Any) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-txcap-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "batch", "AttributeType": "S"},
            {"AttributeName": "row", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "batch", "KeyType": "HASH"},
            {"AttributeName": "row", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, made["TableDescription"]["TableArn"]


def _make_role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role only AppSync may assume, granted PutItem on the one table."""
    name = ctx.unique_name("sim2real-xsvc-txcap-")[:64]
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
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="stage-rows", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="stage-rows"), "NoSuchEntity")
    )
    return arn


def _make_api(ctx: Any, appsync: Any, table: str, role_arn: str) -> tuple[str, str]:
    """An API-key GraphQL API whose stageRows field runs the transaction handler on ``table``."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txcap-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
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
        name="rows",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="rows"), "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="stageRows",
        dataSourceName="rows",
        kind="UNIT",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=HANDLER.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _undo(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="stageRows"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    if "GRAPHQL" not in api.get("uris", {}):
        raise AssertionError(f"the API published no GRAPHQL address, only {sorted(api.get('uris', {}))!r}")
    return ctx.endpoint_url(api["uris"]["GRAPHQL"]), key


def _post(ctx: Any, url: str, key: str, variables: dict) -> dict:
    answer = requests.post(
        url,
        json={"query": STAGE, "variables": variables},
        headers={"x-api-key": key},
        timeout=60,
        verify=ctx.http_verify,
    )
    assert answer.status_code == 200, f"GraphQL answered HTTP {answer.status_code}: {answer.text[:300]}"
    return answer.json()


def _post_once_role_usable(ctx: Any, url: str, key: str, variables: dict) -> dict:
    """A mutation, sent again only while AppSync cannot yet use the fresh role."""
    limit = time.monotonic() + _budget_s(ctx, 90.0)
    body: dict = {}
    for attempt in range(8):
        body = _post(ctx, url, key, variables)
        text = json.dumps(body.get("errors") or []).lower()
        # A fresh role is unusable for a while: AppSync cannot assume it, or DynamoDB
        # does not yet accept the credentials it was issued.
        pending = any(s in text for s in ("unauthorized", "not authorized", "assume", "security token"))
        if not pending or time.monotonic() > limit:
            return body
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return body


def _rows_in(ddb: Any, table: str, batch: str) -> int:
    pages = ddb.get_paginator("query").paginate(
        TableName=table,
        KeyConditionExpression="#b = :b",
        ExpressionAttributeNames={"#b": "batch"},
        ExpressionAttributeValues={":b": {"S": batch}},
        Select="COUNT",
        ConsistentRead=True,
    )
    return sum(page["Count"] for page in pages)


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
    """A TransactWriteItems resolver is held to DynamoDB's 100-item bound: 100 puts all commit,
    while 101 are refused with DynamoDB's length validation error and commit nothing.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    url, key = _make_api(ctx, appsync, table, role_arn)

    full, over = "full-batch", "over-batch"
    hundred = [f"r{n:03d}" for n in range(100)]
    done = _post_once_role_usable(ctx, url, key, {"b": full, "r": hundred})
    assert not done.get("errors"), f"a 100-item transaction answered errors: {done.get('errors')!r}"
    assert done["data"] == {"stageRows": 100}, f"a 100-item transaction returned {done['data']!r}"
    stored = _rows_in(ddb, table, full)
    assert stored == 100, f"after a 100-item transaction the table holds {stored} of its rows"

    refused = _post_once_role_usable(ctx, url, key, {"b": over, "r": hundred + ["r100"]})
    assert refused.get("data") == {"stageRows": None}, f"a 101-item transaction returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"a 101-item transaction answered {len(errors)} errors: {errors!r}"
    # AppSync appends the DynamoDB call's service, status and request id after " (Service: ".
    head = errors[0].get("message", "").partition(" (Service: ")[0]
    got = (errors[0].get("errorType"), head)
    want = ("DynamoDB:DynamoDbException", LIMIT_MESSAGE)
    assert got == want, f"a 101-item transaction: expected {want!r}, got {got!r}"
    left = _rows_in(ddb, table, over)
    assert left == 0, f"the refused 101-item transaction still wrote {left} rows"
    kept = _rows_in(ddb, table, full)
    assert kept == 100, f"the refused transaction changed the committed batch to {kept} rows"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
