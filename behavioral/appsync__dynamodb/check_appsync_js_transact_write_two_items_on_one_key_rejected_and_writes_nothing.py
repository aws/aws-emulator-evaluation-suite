"""appsync-js-transact-write-two-items-on-one-key-rejected-and-writes-nothing."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-two-items-on-one-key-rejected-and-writes-nothing"
GROUP = "js-dynamodb-transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { noop: String }
type Mutation { pairUp(lead: String!, tail: String!): [String] }
schema { query: Query mutation: Mutation }
"""

# Three puts in one transaction: lead, a companion of lead, then tail.
CODE = """import { util } from '@aws-appsync/utils';

function put(code, role) {
  return {
    table: '@TABLE@',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ code: code }),
    attributeValues: util.dynamodb.toMapValues({ role: role }),
  };
}

export function request(ctx) {
  const { lead, tail } = ctx.args;
  return {
    operation: 'TransactWriteItems',
    transactItems: [put(lead, 'lead'), put(lead + '-companion', 'companion'), put(tail, 'tail')],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.map((k) => k.code);
}
"""

PAIR = "mutation P($l: String!, $t: String!) { pairUp(lead: $l, tail: $t) }"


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
    name = ctx.unique_name("sim2real-xsvc-txdup-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, made["TableDescription"]["TableArn"]


def _role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role only AppSync may assume, granted PutItem on the one table."""
    name = ctx.unique_name("sim2real-xsvc-txdup-")[:64]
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
    iam.put_role_policy(RoleName=name, PolicyName="pair-up", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pair-up"), "NoSuchEntity"))
    return arn


def _api(ctx: Any, appsync: Any, table: str, role_arn: str) -> tuple[str, str]:
    """An API-key GraphQL API whose pairUp field runs the three-put transaction on ``table``."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txdup-"),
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
        name="pairs",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="pairs"), "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="pairUp",
        dataSourceName="pairs",
        kind="UNIT",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _undo(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="pairUp"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    if "GRAPHQL" not in api.get("uris", {}):
        raise AssertionError(f"the API published no GRAPHQL address, only {sorted(api.get('uris', {}))!r}")
    return ctx.endpoint_url(api["uris"]["GRAPHQL"]), key


def _pair(ctx: Any, url: str, key: str, lead: str, tail: str) -> dict:
    answer = requests.post(
        url,
        json={"query": PAIR, "variables": {"l": lead, "t": tail}},
        headers={"x-api-key": key},
        timeout=60,
        verify=ctx.http_verify,
    )
    assert answer.status_code == 200, f"GraphQL answered HTTP {answer.status_code}: {answer.text[:300]}"
    return answer.json()


def _pair_once_role_usable(ctx: Any, url: str, key: str, lead: str, tail: str) -> dict:
    """A mutation, sent again only while AppSync cannot yet use the fresh role."""
    limit = time.monotonic() + _budget_s(ctx, 90.0)
    body: dict = {}
    for attempt in range(8):
        body = _pair(ctx, url, key, lead, tail)
        text = json.dumps(body.get("errors") or []).lower()
        # A fresh role is unusable for a while: AppSync cannot assume it, or DynamoDB
        # does not yet accept the credentials it was issued.
        pending = any(s in text for s in ("unauthorized", "not authorized", "assume", "security token"))
        if not pending or time.monotonic() > limit:
            return body
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return body


def _role_of(ddb: Any, table: str, code: str) -> str | None:
    item = ddb.get_item(TableName=table, Key={"code": {"S": code}}, ConsistentRead=True).get("Item")
    return None if item is None else item["role"]["S"]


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
    """A resolver transaction may not hold two request items for one key: three puts on distinct
    keys all commit, while the same puts with the first and last on one key are refused and write none.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _table(ctx, ddb)
    role_arn = _role(ctx, iam, table_arn)
    url, key = _api(ctx, appsync, table, role_arn)

    done = _pair_once_role_usable(ctx, url, key, "north", "south")
    assert not done.get("errors"), f"three puts on distinct keys answered {done.get('errors')!r}"
    assert done["data"] == {"pairUp": ["north", "north-companion", "south"]}, (
        f"three puts on distinct keys returned {done['data']!r}"
    )
    stored = {c: _role_of(ddb, table, c) for c in ("north", "north-companion", "south")}
    assert stored == {"north": "lead", "north-companion": "companion", "south": "tail"}, (
        f"after the committed transaction the table reads {stored!r}"
    )

    refused = _pair_once_role_usable(ctx, url, key, "east", "east")
    assert refused.get("data") == {"pairUp": None}, f"the duplicate-key transaction returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"the duplicate-key transaction answered {len(errors)} errors: {errors!r}"
    # AppSync appends the DynamoDB call's service, status and request id after " (Service: ".
    head = errors[0].get("message", "").partition(" (Service: ")[0]
    got = (errors[0].get("errorType"), head)
    want = ("DynamoDB:DynamoDbException", "Transaction request cannot include multiple operations on one item")
    assert got == want, f"the duplicate-key transaction: expected {want!r}, got {got!r}"
    left = {c: _role_of(ddb, table, c) for c in ("east", "east-companion")}
    assert left == {"east": None, "east-companion": None}, f"the refused transaction still wrote {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
