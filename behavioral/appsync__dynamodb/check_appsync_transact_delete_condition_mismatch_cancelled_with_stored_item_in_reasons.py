"""appsync-transact-delete-condition-mismatch-cancelled-with-stored-item-in-reasons."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-delete-condition-mismatch-cancelled-with-stored-item-in-reasons"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { retire(id: ID!, owner: String!, heir: ID!, withItem: Boolean!): String }
schema { query: Query mutation: Mutation }
"""

_RETIRE = (
    "mutation R($id: ID!, $o: String!, $h: ID!, $w: Boolean!) "
    "{ retire(id: $id, owner: $o, heir: $h, withItem: $w) }"
)

_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const a = ctx.args;
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: '@TABLE@',
        operation: 'DeleteItem',
        key: util.dynamodb.toMapValues({ id: a.id }),
        condition: {
          expression: '#who = :who',
          expressionNames: { '#who': 'owner' },
          expressionValues: util.dynamodb.toMapValues({ ':who': a.owner }),
          returnValuesOnConditionCheckFailure: a.withItem,
        },
      },
      {
        table: '@TABLE@',
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ id: a.heir }),
        attributeValues: util.dynamodb.toMapValues({ owner: a.owner }),
      },
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    const outcome = ctx.result || {};
    util.error(ctx.error.message, ctx.error.type, null, {
      reasons: JSON.stringify(outcome.cancellationReasons || null),
      keys: JSON.stringify(outcome.keys || null),
    });
  }
  return JSON.stringify(ctx.result.keys);
}
"""

_HEADLINE = (
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[ConditionalCheckFailed, None]"
)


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


def _budget(ctx, cap: float) -> float:
    """A wait bound that never exceeds what the runner has left, with a small floor."""
    left = ctx.time_left()
    return max(5.0, min(cap, left - 20.0)) if left is not None else cap


def _drop_table(ddb, ctx, name: str) -> None:
    ddb.delete_table(TableName=name)
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while time.monotonic() < deadline:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name} still present after its delete")


def _drop_role(iam, name: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="transact-rows"),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _schema_ready(ctx, appsync, api_id: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"the schema did not build: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the schema build stayed {state['status']!r}")
        time.sleep(2)


def _role_not_usable_yet(errors: list) -> bool:
    """True when the only problem is a service role AppSync cannot assume or use yet."""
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


def _gql(ctx, url: str, api_key: str, variables: dict) -> dict:
    target, extra = ctx.endpoint_route(url)
    reply = requests.post(
        target,
        json={"query": _RETIRE, "variables": variables},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _gql_once_role_works(ctx, url: str, api_key: str, variables: dict) -> dict:
    """A mutation, repeated only while the fresh service role is not yet usable."""
    pause = 2.0
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for _ in range(9):
        body = _gql(ctx, url, api_key, variables)
        if not _role_not_usable_yet(body.get("errors") or []) or time.monotonic() > deadline:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _cancellation(body: dict) -> tuple:
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {body!r}"
    err = errors[0]
    # AppSync appends a per-request "(Service: ..., Request ID: ...)" tail to the DynamoDB message.
    headline = err.get("message", "").split(" (Service: ")[0]
    info = err.get("errorInfo") or {}
    reasons = json.loads(info["reasons"]) if info.get("reasons") else None
    keys = json.loads(info["keys"]) if info.get("keys") else None
    return err.get("errorType"), headline, reasons, keys


def _row(ddb, table: str, ident: str):
    return ddb.get_item(TableName=table, Key={"id": {"S": ident}}, ConsistentRead=True).get("Item")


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
    """A transactional DeleteItem whose condition fails cancels the whole transaction, and
    ctx.result.cancellationReasons carries the stored item unless the request opts out of it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-retire-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, ctx, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-retire-")[:64]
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
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:DeleteItem", "dynamodb:PutItem"], "Resource": table_arn}
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="transact-rows", PolicyDocument=json.dumps(grant))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-retire-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "rows_" + ctx.unique_name("ds").replace("-", "_")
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
        fieldName="retire",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="retire"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real retire")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"))
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    stored = {"id": {"S": "ledger-7"}, "owner": {"S": "ana"}, "shelf": {"S": "north"}}
    ddb.put_item(TableName=table, Item=stored)

    wrong = _gql_once_role_works(ctx, url, api_key, {"id": "ledger-7", "o": "bruno", "h": "ledger-8", "w": True})
    assert wrong.get("data") == {"retire": None}, f"the cancelled transaction returned data {wrong!r}"
    kind, headline, reasons, keys = _cancellation(wrong)
    assert (kind, headline) == ("DynamoDB:TransactionCanceledException", _HEADLINE), (
        f"a failed DeleteItem condition answered {(kind, headline)!r}"
    )
    assert keys is None, f"a cancelled transaction still reported keys {keys!r}"
    assert isinstance(reasons, list) and len(reasons) == 2, f"cancellationReasons were {reasons!r}"
    first, second = reasons
    assert (first.get("type"), first.get("message")) == (
        "ConditionalCheckFailed",
        "The conditional request failed",
    ), f"the DeleteItem's reason was {first!r}"
    assert first.get("item") == {"id": "ledger-7", "owner": "ana", "shelf": "north"}, (
        f"the reason did not carry the stored item that failed the check: {first.get('item')!r}"
    )
    assert (second.get("type"), second.get("message")) == ("None", "None"), (
        f"the PutItem that broke no rule had reason {second!r}"
    )
    assert _row(ddb, table, "ledger-7") == stored, "the item whose delete was cancelled changed"
    assert _row(ddb, table, "ledger-8") is None, "the PutItem in the cancelled transaction was written"

    quiet = _gql_once_role_works(ctx, url, api_key, {"id": "ledger-7", "o": "bruno", "h": "ledger-8", "w": False})
    kind, headline, reasons, _ = _cancellation(quiet)
    assert (kind, headline) == ("DynamoDB:TransactionCanceledException", _HEADLINE), (
        f"the opted-out failure answered {(kind, headline)!r}"
    )
    assert isinstance(reasons, list) and len(reasons) == 2, f"cancellationReasons were {reasons!r}"
    assert reasons[0].get("type") == "ConditionalCheckFailed" and reasons[0].get("item") is None, (
        f"with returnValuesOnConditionCheckFailure false the reason was {reasons[0]!r}"
    )

    right = _gql_once_role_works(ctx, url, api_key, {"id": "ledger-7", "o": "ana", "h": "ledger-8", "w": True})
    assert "errors" not in right, f"the transaction with a matching owner failed: {right.get('errors')!r}"
    assert json.loads(right["data"]["retire"]) == [{"id": "ledger-7"}, {"id": "ledger-8"}], (
        f"the committed transaction reported keys {right['data']!r}"
    )
    assert _row(ddb, table, "ledger-7") is None, "the matching conditional delete left the item in place"
    heir = _row(ddb, table, "ledger-8")
    assert heir == {"id": {"S": "ledger-8"}, "owner": {"S": "ana"}}, f"the committed put reads {heir!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
