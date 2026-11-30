"""appsync-transact-condition-failure-rejected-with-existing-item-in-reason."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-condition-failure-rejected-with-existing-item-in-reason"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """type Query {
  ping: String
}
type Mutation {
  reserve(left: ID!, right: ID!, holder: String!, quiet: Boolean!): Int
}
schema {
  query: Query
  mutation: Mutation
}
"""
_RESERVE = (
    "mutation R($l: ID!, $r: ID!, $h: String!, $q: Boolean!) "
    "{ reserve(left: $l, right: $r, holder: $h, quiet: $q) }"
)
_CODE = """import { util } from '@aws-appsync/utils';

function claim(id, holder, quiet) {
  const condition = { expression: 'attribute_not_exists(pk)' };
  if (quiet) {
    condition.returnValuesOnConditionCheckFailure = false;
  }
  return {
    table: '%TABLE%',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk: id }),
    attributeValues: util.dynamodb.toMapValues({ holder: holder }),
    condition: condition,
  };
}

export function request(ctx) {
  const a = ctx.args;
  return {
    operation: 'TransactWriteItems',
    transactItems: [claim(a.left, a.holder, a.quiet), claim(a.right, a.holder, a.quiet)],
  };
}

export function response(ctx) {
  if (ctx.error) {
    const reasons = (ctx.result && ctx.result.cancellationReasons) || [];
    const detail = reasons.map((r) => ({ type: r.type, item: r.item === undefined ? null : r.item }));
    util.error(ctx.error.message, ctx.error.type, null, { reasons: detail });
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
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="conditional-puts"),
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


def _reserve(ctx, url: str, key: str, left: str, right: str, holder: str, quiet: bool) -> dict:
    resp = requests.post(
        url,
        json={"query": _RESERVE, "variables": {"l": left, "r": right, "h": holder, "q": quiet}},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]}"
    return resp.json()


def _reserve_once_role_usable(ctx, url: str, key: str, left: str, right: str, holder: str) -> dict:
    """The first mutation, repeated while AppSync cannot yet assume the newly created role."""
    pause = 2.0
    for _ in range(8):
        body = _reserve(ctx, url, key, left, right, holder, False)
        errs = body.get("errors") or []
        if not any("not authorized" in (e.get("message") or "").lower() for e in errs) and not any(
            e.get("errorType") == "Unauthorized" for e in errs
        ):
            return body
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


def _cancellation(body: dict) -> tuple:
    """``(errorType, message headline, per-item reasons)`` of a mutation that must have been cancelled."""
    assert body.get("data") == {"reserve": None}, f"the cancelled mutation returned data {body.get('data')!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    # The message carries a per-request suffix naming the DynamoDB call and its request id.
    headline = (errors[0].get("message") or "").partition(" (Service: ")[0]
    reasons = (errors[0].get("errorInfo") or {}).get("reasons")
    return errors[0].get("errorType"), headline, reasons


def _row(ddb, table: str, pk: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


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
    """A TransactWriteItems resolver whose condition fails is cancelled and, by default, returns the
    stored item at the failing position of cancellationReasons; returnValuesOnConditionCheckFailure
    false withholds it. Neither cancelled transaction writes anything.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-txold-")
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

    role = ctx.unique_name("sim2real-xsvc-txold-")[:64]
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
        PolicyName="conditional-puts",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
            }
        ),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txold-"), authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = ctx.unique_name("sim2real_xsvc_txold_").replace("-", "_")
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
        fieldName="reserve",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("%TABLE%", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="reserve"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id, description="transact reasons")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    assert "GRAPHQL" in api["uris"], f"the API published no GRAPHQL address: {sorted(api['uris'])!r}"
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    first = _reserve_once_role_usable(ctx, url, key, "seat-1", "seat-2", "dana")
    assert not first.get("errors"), f"the transaction on free keys answered errors: {first.get('errors')!r}"
    assert first["data"] == {"reserve": 2}, f"the transaction on free keys reported {first['data']!r}"
    held = {"pk": {"S": "seat-1"}, "holder": {"S": "dana"}}
    assert _row(ddb, table, "seat-1") == held, f"seat-1 reads {_row(ddb, table, 'seat-1')!r}"

    expected_head = (
        "DynamoDB:TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    )
    default = _cancellation(_reserve(ctx, url, key, "seat-3", "seat-1", "eli", False))
    assert default[:2] == expected_head, f"the cancellation: expected {expected_head!r}, got {default[:2]!r}"
    want = [
        {"type": "None", "item": None},
        {"type": "ConditionalCheckFailed", "item": {"pk": "seat-1", "holder": "dana"}},
    ]
    assert default[2] == want, f"by default the reasons should carry the stored item: got {default[2]!r}"

    quiet = _cancellation(_reserve(ctx, url, key, "seat-4", "seat-1", "eli", True))
    assert quiet[:2] == expected_head, f"the quiet cancellation: expected {expected_head!r}, got {quiet[:2]!r}"
    want_quiet = [{"type": "None", "item": None}, {"type": "ConditionalCheckFailed", "item": None}]
    assert quiet[2] == want_quiet, f"with the return disabled the reasons should hold no item: got {quiet[2]!r}"

    for pk in ("seat-3", "seat-4"):
        assert _row(ddb, table, pk) is None, f"{pk} was written by a cancelled transaction: {_row(ddb, table, pk)!r}"
    assert _row(ddb, table, "seat-1") == held, f"the conflicting item changed to {_row(ddb, table, 'seat-1')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
