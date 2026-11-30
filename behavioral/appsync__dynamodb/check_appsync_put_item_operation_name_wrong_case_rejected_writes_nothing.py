"""appsync-put-item-operation-name-wrong-case-rejected-writes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-put-item-operation-name-wrong-case-rejected-writes-nothing"
GROUP = "put-item"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { ping: String }
type Mutation { stash(id: ID!, label: String!, op: String!): String }
schema { query: Query mutation: Mutation }
"""

STASH = "mutation S($i: ID!, $l: String!, $o: String!) { stash(id: $i, label: $l, op: $o) }"

# The operation name comes from the caller, so one resolver sends both the exact and the
# case-shifted value.
CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: ctx.args.op,
    key: util.dynamodb.toMapValues({ pk: ctx.args.id }),
    attributeValues: util.dynamodb.toMapValues({ label: ctx.args.label }),
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.label;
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
    iam.delete_role_policy(RoleName=role, PolicyName="stash-table")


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


def _stash(ctx, url: str, api_key: str, item_id: str, label: str, op: str) -> dict:
    target, headers = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": STASH, "variables": {"i": item_id, "l": label, "o": op}},
        headers={"x-api-key": api_key, **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _first_stash(ctx, url: str, api_key: str, *args) -> dict:
    """The first write, repeated while AppSync cannot yet assume the new role."""
    until = _deadline(ctx, 120)
    pause = 1.0
    for _ in range(10):
        body = _stash(ctx, url, api_key, *args)
        denied = [e for e in body.get("errors") or [] if e.get("errorType") == "Unauthorized"]
        if not denied or time.monotonic() > until:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


def _stored(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _only_error(body: dict) -> tuple:
    errors = body.get("errors")
    if not errors:
        raise AssertionError(f"the request was expected to be refused but succeeded: {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A DynamoDB request whose operation is not the exact literal 'PutItem' is refused before
    any write, while the same request naming 'PutItem' stores the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-putitem.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-stash-")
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

    role = ctx.unique_name("sim2real-xsvc-stash-")[:64]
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
        PolicyName="stash-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_inline_policy(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-stash-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="stashtable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="stashtable"), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="stash",
        dataSourceName="stashtable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="stash"),
        "NotFoundException",
    ))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"
    ))
    assert "GRAPHQL" in api.get("uris", {}), f"the API published no GraphQL address: {api.get('uris')!r}"
    url = api["uris"]["GRAPHQL"]

    # Control: the exact operation literal writes the item.
    ok = _first_stash(ctx, url, api_key, "box-1", "first", "PutItem")
    assert not ok.get("errors"), f"the PutItem request was refused: {ok!r}"
    assert ok["data"] == {"stash": "first"}, f"the PutItem request answered {ok['data']!r}"
    assert _stored(ddb, table, "box-1") == {"pk": {"S": "box-1"}, "label": {"S": "first"}}, (
        f"box-1 reads {_stored(ddb, table, 'box-1')!r} after PutItem"
    )

    # The one change: the operation name differs from 'PutItem' only in case.
    shifted = "putItem"
    bad = _stash(ctx, url, api_key, "box-2", "second", shifted)
    assert bad.get("data") == {"stash": None}, f"the refused request returned data {bad!r}"
    got = _only_error(bad)
    expected = ("Code", f"Unsupported operation '{shifted}'.")
    assert got == expected, f"the case-shifted operation: expected {expected!r}, got {got!r}"
    assert _stored(ddb, table, "box-2") is None, (
        f"the refused request still wrote box-2: {_stored(ddb, table, 'box-2')!r}"
    )

    # The identical request with the exact literal now writes box-2.
    fixed = _stash(ctx, url, api_key, "box-2", "second", "PutItem")
    assert not fixed.get("errors"), f"the PutItem request for box-2 was refused: {fixed!r}"
    assert _stored(ddb, table, "box-2") == {"pk": {"S": "box-2"}, "label": {"S": "second"}}, (
        f"box-2 reads {_stored(ddb, table, 'box-2')!r} after PutItem"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
