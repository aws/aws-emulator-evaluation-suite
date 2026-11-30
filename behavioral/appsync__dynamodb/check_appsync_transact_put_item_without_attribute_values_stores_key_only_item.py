"""appsync-transact-put-item-without-attribute-values-stores-key-only-item."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-put-item-without-attribute-values-stores-key-only-item"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { stamp(bin: ID!, reuse: String!, filled: String!, fresh: String!, label: String!): String }
schema { query: Query mutation: Mutation }
"""

_STAMP = (
    "mutation T($b: ID!, $r: String!, $f: String!, $n: String!, $l: String!) "
    "{ stamp(bin: $b, reuse: $r, filled: $f, fresh: $n, label: $l) }"
)

# The first and third items carry no attributeValues at all.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const a = ctx.args;
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      { table: '@TABLE@', operation: 'PutItem', key: util.dynamodb.toMapValues({ bin: a.bin, slot: a.reuse }) },
      {
        table: '@TABLE@',
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ bin: a.bin, slot: a.filled }),
        attributeValues: util.dynamodb.toMapValues({ label: a.label }),
      },
      { table: '@TABLE@', operation: 'PutItem', key: util.dynamodb.toMapValues({ bin: a.bin, slot: a.fresh }) },
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return JSON.stringify(ctx.result.keys);
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bound(ctx, cap: float) -> float:
    """A wait length of at most ``cap`` that fits the runner's remaining time, floored at 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _delete_table(ctx, ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    end = time.monotonic() + _bound(ctx, 120.0)
    while time.monotonic() < end:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name} remained after its delete")


def _delete_role(iam, name: str) -> None:
    for step in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stamp-writes"),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _schema_done(ctx, appsync, api_id: str) -> None:
    end = time.monotonic() + _bound(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        if status["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {status.get('details')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"schema creation was still {status['status']!r}")
        time.sleep(2)


def _role_unready(errors: list) -> bool:
    """Whether the errors only report a service role AppSync cannot assume or use yet."""
    for err in errors:
        kind, text = err.get("errorType", ""), err.get("message", "")
        if kind == "Unauthorized" and text.startswith("Unable to assume role"):
            return True
        if kind == "DynamoDB:DynamoDbException" and (
            text.startswith("The security token included in the request is invalid")
            or "is not authorized to perform" in text
        ):
            return True
    return False


def _stamp(ctx, url: str, api_key: str, variables: dict) -> dict:
    target, extra = ctx.endpoint_route(url)
    reply = requests.post(
        target,
        json={"query": _STAMP, "variables": variables},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _stamp_once_role_ready(ctx, url: str, api_key: str, variables: dict) -> dict:
    """The mutation, sent again only while the new service role is still propagating."""
    pause = 2.0
    end = time.monotonic() + _bound(ctx, 90.0)
    for _ in range(9):
        body = _stamp(ctx, url, api_key, variables)
        if not _role_unready(body.get("errors") or []) or time.monotonic() > end:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _read(ddb, table: str, bin_id: str, slot: str):
    key = {"bin": {"S": bin_id}, "slot": {"S": slot}}
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")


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
    """A transactional PutItem may omit attributeValues: it stores an item of the key alone, replacing
    every attribute of an existing item, while the other puts of the transaction keep theirs.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-stamp-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "bin", "AttributeType": "S"},
            {"AttributeName": "slot", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "bin", "KeyType": "HASH"},
            {"AttributeName": "slot", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_table(ctx, ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-stamp-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="stamp-writes", PolicyDocument=json.dumps(grant))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-stamp-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_done(ctx, appsync, api_id)

    source = "bins_" + ctx.unique_name("ds").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="stamp",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="stamp"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real stamp")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"))
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    ddb.put_item(
        TableName=table,
        Item={
            "bin": {"S": "bin-9"},
            "slot": {"S": "a1"},
            "label": {"S": "worn"},
            "weight": {"N": "3"},
        },
    )

    body = _stamp_once_role_ready(
        ctx, url, api_key, {"b": "bin-9", "r": "a1", "f": "a2", "n": "a3", "l": "sealed"}
    )
    assert "errors" not in body, f"the transaction failed: {body.get('errors')!r}"
    keys = json.loads(body["data"]["stamp"])
    assert keys == [
        {"bin": "bin-9", "slot": "a1"},
        {"bin": "bin-9", "slot": "a2"},
        {"bin": "bin-9", "slot": "a3"},
    ], f"the transaction reported keys {keys!r}, expected the three in request order"

    reused = _read(ddb, table, "bin-9", "a1")
    assert reused == {"bin": {"S": "bin-9"}, "slot": {"S": "a1"}}, (
        f"a put without attributeValues over a stored item left {reused!r}, expected the key alone"
    )
    filled = _read(ddb, table, "bin-9", "a2")
    assert filled == {"bin": {"S": "bin-9"}, "slot": {"S": "a2"}, "label": {"S": "sealed"}}, (
        f"the put with attributeValues stored {filled!r}"
    )
    fresh = _read(ddb, table, "bin-9", "a3")
    assert fresh == {"bin": {"S": "bin-9"}, "slot": {"S": "a3"}}, (
        f"a put without attributeValues on a new key stored {fresh!r}, expected the key alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
