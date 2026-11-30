"""appsync-transact-write-failed-condition-check-rejected-cancels-update-and-delete."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-write-failed-condition-check-rejected-cancels-update-and-delete"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { settle(gate: String!): Int }
schema { query: Query mutation: Mutation }
"""
_MUTATION = "mutation T($g: String!) { settle(gate: $g) }"
# One transaction: bump a counter, drop a ticket, and require the gate item to hold a state.
_RESOLVER = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: '__TABLE__',
        operation: 'UpdateItem',
        key: util.dynamodb.toMapValues({ pk: 'tally' }),
        update: {
          expression: 'SET #c = #c + :step',
          expressionNames: { '#c': 'count' },
          expressionValues: util.dynamodb.toMapValues({ ':step': 1 }),
        },
      },
      {
        table: '__TABLE__',
        operation: 'DeleteItem',
        key: util.dynamodb.toMapValues({ pk: 'ticket' }),
      },
      {
        table: '__TABLE__',
        operation: 'ConditionCheck',
        key: util.dynamodb.toMapValues({ pk: 'gate' }),
        condition: {
          expression: '#s = :want',
          expressionNames: { '#s': 'state' },
          expressionValues: util.dynamodb.toMapValues({ ':want': ctx.args.gate }),
        },
      },
    ],
  };
}
export function response(ctx) {
  if (ctx.error) {
    const why = ((ctx.result && ctx.result.cancellationReasons) || []).map((r) => r.type);
    util.error(ctx.error.message, ctx.error.type, null, { why: why });
  }
  return ctx.result.keys.length;
}
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _table_gone(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _role_gone(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _schema_built(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it succeeds; a FAILED build fails the check."""
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60.0))
    while True:
        now = appsync.get_schema_creation_status(apiId=api_id)
        if now["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert now["status"] != "FAILED", f"schema build failed: {now.get('details')!r}"
        assert time.monotonic() < deadline, f"schema build still {now['status']!r}"
        time.sleep(2)


def _role_not_ready(error: dict) -> bool:
    """A GraphQL error AppSync answers while a just-created service role is not yet usable."""
    if error.get("errorType") in {"Unauthorized", "UnauthorizedException", "DynamoDB:AccessDeniedException"}:
        return True
    # Credentials of a role IAM has not finished propagating are refused as an invalid token.
    return "security token included in the request is invalid" in error.get("message", "")


def _settle(ctx, url: str, api_key: str, gate: str) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": _MUTATION, "variables": {"g": gate}},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _settle_when_role_usable(ctx, url: str, api_key: str, gate: str) -> dict:
    """The first mutation, sent again while AppSync cannot yet use the role it was just given."""
    pause = 2.0
    body: dict = {}
    for _ in range(9):
        body = _settle(ctx, url, api_key, gate)
        if not any(_role_not_ready(e) for e in body.get("errors") or []):
            return body
        if (ctx.time_left() or 300.0) < pause + 60.0:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


def _read(ddb, table: str, pk: str) -> dict | None:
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
    """A TransactWriteItems resolver whose ConditionCheck fails is cancelled as a whole: its
    UpdateItem and DeleteItem are not applied and per-item reasons are returned, while the same
    transaction with a satisfied check applies both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-txcc-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _table_gone(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    tally = {"pk": {"S": "tally"}, "count": {"N": "5"}}
    ticket = {"pk": {"S": "ticket"}, "note": {"S": "pending"}}
    gate = {"pk": {"S": "gate"}, "state": {"S": "open"}}
    for item in (tally, ticket, gate):
        ddb.put_item(TableName=table, Item=item)

    role = ctx.unique_name("sim2real-xsvc-txcc-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "appsync.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _role_gone(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="transact-items",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "dynamodb:UpdateItem",
                            "dynamodb:DeleteItem",
                            "dynamodb:ConditionCheckItem",
                        ],
                        "Resource": table_arn,
                    }
                ],
            }
        ),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txcc-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_built(ctx, appsync, api_id)

    source = ctx.unique_name("sim2real_txcc_ds_").replace("-", "_")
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
        fieldName="settle",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_RESOLVER.replace("__TABLE__", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="settle"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real transaction")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    refused = _settle_when_role_usable(ctx, url, api_key, "closed")
    assert refused.get("data") == {"settle": None}, f"the cancelled transaction returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the cancelled transaction, got {errors!r}"
    # AppSync appends the DynamoDB service, status and request id in parentheses.
    message = errors[0].get("message", "").split(" (Service: ")[0]
    assert (errors[0].get("errorType"), message) == (
        "DynamoDB:TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, None, ConditionalCheckFailed]",
    ), f"the cancellation was {errors[0].get('errorType')!r}: {message!r}"
    why = (errors[0].get("errorInfo") or {}).get("why")
    assert why == ["None", "None", "ConditionalCheckFailed"], f"per-item reasons were {why!r}"
    assert _read(ddb, table, "tally") == tally, (
        f"the cancelled UpdateItem changed the counter: {_read(ddb, table, 'tally')!r}"
    )
    assert _read(ddb, table, "ticket") == ticket, (
        f"the cancelled DeleteItem removed or changed the ticket: {_read(ddb, table, 'ticket')!r}"
    )

    applied = _settle(ctx, url, api_key, "open")
    assert not applied.get("errors"), f"the satisfied transaction reported errors: {applied.get('errors')!r}"
    assert applied.get("data") == {"settle": 3}, f"the satisfied transaction returned {applied.get('data')!r}"
    after = _read(ddb, table, "tally")
    assert after == {"pk": {"S": "tally"}, "count": {"N": "6"}}, f"the counter reads {after!r}, expected 6"
    gone = _read(ddb, table, "ticket")
    assert gone is None, f"the ticket survived the applied DeleteItem: {gone!r}"
    assert _read(ddb, table, "gate") == gate, f"the checked item changed: {_read(ddb, table, 'gate')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
