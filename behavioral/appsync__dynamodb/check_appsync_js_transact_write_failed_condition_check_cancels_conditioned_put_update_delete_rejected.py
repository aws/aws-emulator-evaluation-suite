"""appsync-js-transact-write-failed-condition-check-cancels-conditioned-put-update-delete-rejected."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-failed-condition-check-cancels-conditioned-put-update-delete-rejected"
GROUP = "js-dynamodb-transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { noop: String }
type Mutation { settle(gateFlag: String!): [String] }
schema { query: Query mutation: Mutation }
"""

# One request item of each type, each carrying its own transaction condition.
CODE = """import { util } from '@aws-appsync/utils';

const T = '@TABLE@';

export function request(ctx) {
  const v = util.dynamodb.toMapValues;
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: T,
        operation: 'PutItem',
        key: v({ pk: 'fresh' }),
        attributeValues: v({ note: 'added' }),
        condition: { expression: 'attribute_not_exists(pk)' },
      },
      {
        table: T,
        operation: 'UpdateItem',
        key: v({ pk: 'counter' }),
        update: { expression: 'SET tally = tally + :step', expressionValues: v({ ':step': 1 }) },
        condition: { expression: 'tally = :was', expressionValues: v({ ':was': 1 }) },
      },
      {
        table: T,
        operation: 'DeleteItem',
        key: v({ pk: 'retired' }),
        condition: {
          expression: '#st = :old',
          expressionNames: { '#st': 'state' },
          expressionValues: v({ ':old': 'old' }),
        },
      },
      {
        table: T,
        operation: 'ConditionCheck',
        key: v({ pk: 'gate' }),
        condition: {
          expression: '#fl = :want',
          expressionNames: { '#fl': 'flag' },
          expressionValues: v({ ':want': ctx.args.gateFlag }),
        },
      },
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    const why = (ctx.result && ctx.result.cancellationReasons) || [];
    util.error(ctx.error.message, ctx.error.type, null, {
      reasons: why.map((r) => r.type),
      held: why.length > 3 ? why[3].item : null,
    });
  }
  return ctx.result.keys.map((k) => k.pk);
}
"""

SETTLE = "mutation Settle($f: String!) { settle(gateFlag: $f) }"

CANCELLED = (
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[None, None, None, ConditionalCheckFailed]"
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


def _table(ctx: Any, ddb: Any) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-txcond-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, made["TableDescription"]["TableArn"]


def _role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role only AppSync may assume, granted the four transaction item actions on the table."""
    name = ctx.unique_name("sim2real-xsvc-txcond-")[:64]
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
    actions = ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:ConditionCheckItem"]
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="settle", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="settle"), "NoSuchEntity"))
    return arn


def _api(ctx: Any, appsync: Any, table: str, role_arn: str) -> tuple[str, str]:
    """An API-key GraphQL API whose settle field runs the four-item transaction on ``table``."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txcond-"),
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
        name="ledger",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="ledger"), "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="settle",
        dataSourceName="ledger",
        kind="UNIT",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _undo(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="settle"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    if "GRAPHQL" not in api.get("uris", {}):
        raise AssertionError(f"the API published no GRAPHQL address, only {sorted(api.get('uris', {}))!r}")
    return ctx.endpoint_url(api["uris"]["GRAPHQL"]), key


def _settle(ctx: Any, url: str, key: str, flag: str) -> dict:
    answer = requests.post(
        url,
        json={"query": SETTLE, "variables": {"f": flag}},
        headers={"x-api-key": key},
        timeout=60,
        verify=ctx.http_verify,
    )
    assert answer.status_code == 200, f"GraphQL answered HTTP {answer.status_code}: {answer.text[:300]}"
    return answer.json()


def _settle_once_role_usable(ctx: Any, url: str, key: str, flag: str) -> dict:
    """A mutation, sent again only while AppSync cannot yet use the fresh role."""
    limit = time.monotonic() + _budget_s(ctx, 90.0)
    body: dict = {}
    for attempt in range(8):
        body = _settle(ctx, url, key, flag)
        text = json.dumps(body.get("errors") or []).lower()
        # A fresh role is unusable for a while: AppSync cannot assume it, or DynamoDB
        # does not yet accept the credentials it was issued.
        pending = any(s in text for s in ("unauthorized", "not authorized", "assume", "security token"))
        if not pending or time.monotonic() > limit:
            return body
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return body


def _snapshot(ddb: Any, table: str) -> dict:
    """Every seeded or written key's item, read strongly consistent, by its pk."""
    out = {}
    for pk in ("fresh", "counter", "retired", "gate"):
        out[pk] = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    return out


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
    """A resolver transaction whose PutItem, UpdateItem and DeleteItem conditions hold is cancelled
    whole when its ConditionCheck's condition fails, returning the checked item; it commits all
    three once that condition holds.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _table(ctx, ddb)
    role_arn = _role(ctx, iam, table_arn)
    url, key = _api(ctx, appsync, table, role_arn)

    seeded = {
        "counter": {"pk": {"S": "counter"}, "tally": {"N": "1"}},
        "retired": {"pk": {"S": "retired"}, "state": {"S": "old"}},
        "gate": {"pk": {"S": "gate"}, "flag": {"S": "open"}},
    }
    for item in seeded.values():
        ddb.put_item(TableName=table, Item=item)
    before = {"fresh": None, **seeded}

    refused = _settle_once_role_usable(ctx, url, key, "shut")
    assert refused.get("data") == {"settle": None}, f"the cancelled transaction returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"the cancelled transaction answered {len(errors)} errors: {errors!r}"
    # AppSync appends the DynamoDB call's service, status and request id after " (Service: ".
    head = errors[0].get("message", "").partition(" (Service: ")[0]
    got = (errors[0].get("errorType"), head)
    want = ("DynamoDB:TransactionCanceledException", CANCELLED)
    assert got == want, f"a failed ConditionCheck: expected {want!r}, got {got!r}"
    info = errors[0].get("errorInfo") or {}
    reasons = info.get("reasons")
    assert reasons == ["None", "None", "None", "ConditionalCheckFailed"], f"cancellation reasons were {reasons!r}"
    held = info.get("held")
    assert held == {"pk": "gate", "flag": "open"}, f"the failed ConditionCheck returned item {held!r}"
    after_refusal = _snapshot(ddb, table)
    assert after_refusal == before, f"the cancelled transaction changed the table: {after_refusal!r}"

    done = _settle_once_role_usable(ctx, url, key, "open")
    assert not done.get("errors"), f"the transaction with every condition met answered {done.get('errors')!r}"
    assert done["data"] == {"settle": ["fresh", "counter", "retired", "gate"]}, (
        f"the committed transaction returned keys {done['data']!r}"
    )
    committed = _snapshot(ddb, table)
    expected = {
        "fresh": {"pk": {"S": "fresh"}, "note": {"S": "added"}},
        "counter": {"pk": {"S": "counter"}, "tally": {"N": "2"}},
        "retired": None,
        "gate": seeded["gate"],
    }
    assert committed == expected, f"after the committed transaction the table reads {committed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
