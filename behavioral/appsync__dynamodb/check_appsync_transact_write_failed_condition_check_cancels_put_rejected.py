"""appsync-transact-write-failed-condition-check-cancels-put-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-write-failed-condition-check-cancels-put-rejected"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { ping: String }
type Mutation { reserve(slot: ID!, gate: ID!, holder: String!): Int }
schema { query: Query mutation: Mutation }
"""

RESERVE = "mutation R($s: ID!, $g: ID!, $h: String!) { reserve(slot: $s, gate: $g, holder: $h) }"

# The PutItem carries no condition of its own; only the ConditionCheck on a second item guards it.
CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: TABLE,
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ pk: ctx.args.slot }),
        attributeValues: util.dynamodb.toMapValues({ holder: ctx.args.holder }),
      },
      {
        table: TABLE,
        operation: 'ConditionCheck',
        key: util.dynamodb.toMapValues({ pk: ctx.args.gate }),
        condition: {
          expression: '#st = :open',
          expressionNames: { '#st': 'gateState' },
          expressionValues: util.dynamodb.toMapValues({ ':open': 'open' }),
        },
      },
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    const reasons = (ctx.result && ctx.result.cancellationReasons) || [];
    util.error(ctx.error.message, ctx.error.type, null, { reasons: reasons.map((r) => r.type) });
  }
  return ctx.result.keys.length;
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
    iam.delete_role_policy(RoleName=role, PolicyName="gate-table")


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


def _post(ctx, url: str, api_key: str, variables: dict) -> dict:
    target, headers = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": RESERVE, "variables": variables},
        headers={"x-api-key": api_key, **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _post_once_role_works(ctx, url: str, api_key: str, variables: dict) -> dict:
    """The first request, repeated while the new role is not yet assumable by AppSync."""
    until = _deadline(ctx, 120)
    pause = 1.0
    for _ in range(10):
        body = _post(ctx, url, api_key, variables)
        denied = [e for e in body.get("errors") or [] if e.get("errorType") == "Unauthorized"]
        if not denied or time.monotonic() > until:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


def _stored(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _refusal(body: dict) -> tuple:
    """``(errorType, message, reasons)`` of the one error, the per-call suffix cut off."""
    errors = body.get("errors")
    if not errors:
        raise AssertionError(f"the transaction was expected to be cancelled but succeeded: {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    err = errors[0]
    message = err.get("message", "").partition(" (Service: ")[0]
    return err.get("errorType"), message, (err.get("errorInfo") or {}).get("reasons")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems ConditionCheck guards the whole transaction: while it is false a
    PutItem on another item is cancelled and not written, and once it holds the same call writes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-gate-")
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

    role = ctx.unique_name("sim2real-xsvc-gate-")[:64]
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
        PolicyName="gate-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:PutItem", "dynamodb:ConditionCheckItem"],
                "Resource": table_arn,
            }],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_inline_policy(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-gate-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="gatetable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="gatetable"), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="reserve",
        dataSourceName="gatetable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE.replace("TABLE", json.dumps(table)),
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="reserve"),
        "NotFoundException",
    ))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"
    ))
    assert "GRAPHQL" in api.get("uris", {}), f"the API published no GraphQL address: {api.get('uris')!r}"
    url = api["uris"]["GRAPHQL"]

    ddb.put_item(TableName=table, Item={"pk": {"S": "gate-open"}, "gateState": {"S": "open"}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "gate-shut"}, "gateState": {"S": "shut"}})

    # Control: the guard holds, so the put lands and both keys are reported.
    ok = _post_once_role_works(ctx, url, api_key, {"s": "slot-1", "g": "gate-open", "h": "ana"})
    assert not ok.get("errors"), f"the transaction with an open gate was refused: {ok!r}"
    assert ok["data"] == {"reserve": 2}, f"the open-gate transaction answered {ok['data']!r}"
    assert _stored(ddb, table, "slot-1") == {"pk": {"S": "slot-1"}, "holder": {"S": "ana"}}, (
        f"slot-1 reads {_stored(ddb, table, 'slot-1')!r} after the open-gate transaction"
    )

    # The one broken thing: the guarded item fails its condition.
    shut = _post(ctx, url, api_key, {"s": "slot-2", "g": "gate-shut", "h": "ben"})
    assert shut.get("data") == {"reserve": None}, f"the cancelled call returned data {shut!r}"
    got = _refusal(shut)
    expected = (
        "DynamoDB:TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
        ["None", "ConditionalCheckFailed"],
    )
    assert got == expected, f"the shut-gate cancellation: expected {expected!r}, got {got!r}"
    assert _stored(ddb, table, "slot-2") is None, (
        f"the put guarded by a false ConditionCheck was written: {_stored(ddb, table, 'slot-2')!r}"
    )
    gate = _stored(ddb, table, "gate-shut")
    assert gate == {"pk": {"S": "gate-shut"}, "gateState": {"S": "shut"}}, (
        f"the condition-checked item changed to {gate!r}"
    )

    # Repair only the guard, then send the identical request again.
    ddb.put_item(TableName=table, Item={"pk": {"S": "gate-shut"}, "gateState": {"S": "open"}})
    again = _post(ctx, url, api_key, {"s": "slot-2", "g": "gate-shut", "h": "ben"})
    assert not again.get("errors"), f"the same transaction after opening the gate was refused: {again!r}"
    assert again["data"] == {"reserve": 2}, f"the repeated transaction answered {again['data']!r}"
    assert _stored(ddb, table, "slot-2") == {"pk": {"S": "slot-2"}, "holder": {"S": "ben"}}, (
        f"slot-2 reads {_stored(ddb, table, 'slot-2')!r} once its gate was open"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
