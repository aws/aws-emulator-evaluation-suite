"""appsync-transact-delete-without-condition-removes-items-in-any-state."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-delete-without-condition-removes-items-in-any-state"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { purge(ids: [ID!]!): [String] }
schema { query: Query mutation: Mutation }
"""

_DOC = "mutation Purge($ids: [ID!]!) { purge(ids: $ids) }"

# The transact items carry no condition, so DynamoDB is told to delete each key unconditionally.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'TransactWriteItems',
    transactItems: ctx.args.ids.map((id) => ({
      table: '@TABLE@',
      operation: 'DeleteItem',
      key: util.dynamodb.toMapValues({ pk: id }),
    })),
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.map((k) => k.pk);
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="transact-deletes")
    iam.delete_role(RoleName=role)


def _schema_ready(ctx, appsync, api_id: str) -> None:
    """Wait for the schema build to finish; a FAILED build fails the check."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"schema did not build: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema build stuck at {state['status']!r}"
        time.sleep(2)


def _post(ctx, url: str, api_key: str, ids: list[str]) -> dict:
    reply = requests.post(
        ctx.endpoint_url(url),
        json={"query": _DOC, "variables": {"ids": ids}},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _purge_once_role_works(ctx, url: str, api_key: str, ids: list[str]) -> dict:
    """Send the mutation, waiting out a service role AppSync cannot assume yet."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause = 2.0
    for _ in range(9):
        body = _post(ctx, url, api_key, ids)
        kinds = [e.get("errorType") for e in body.get("errors") or []]
        if "Unauthorized" not in kinds or time.monotonic() > deadline:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _read(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems DeleteItem with no condition deletes its key whatever the stored item
    holds, an absent key included, and the resolver gets every key back in request order.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-txdel-")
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

    stored = {
        "locked": {"pk": {"S": "locked"}, "state": {"S": "held"}, "rev": {"N": "7"}},
        "plain": {"pk": {"S": "plain"}, "tags": {"SS": ["a", "b"]}},
        "bystander": {"pk": {"S": "bystander"}, "state": {"S": "held"}},
    }
    for item in stored.values():
        ddb.put_item(TableName=table, Item=item)

    role = ctx.unique_name("sim2real-xsvc-txdel-")[:64]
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="transact-deletes",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "dynamodb:DeleteItem", "Resource": table_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txdel-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "purge_" + ctx.unique_name("s").replace("-", "_")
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
        fieldName="purge",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="purge"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real purge")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address, only {sorted(uris)!r}"

    order = ["plain", "never-written", "locked"]
    body = _purge_once_role_works(ctx, uris["GRAPHQL"], api_key, order)
    assert "errors" not in body, f"the unconditional deletes reported errors: {body.get('errors')!r}"
    assert body["data"] == {"purge": order}, (
        f"the transaction returned keys {body['data']!r}, expected {order!r} in request order"
    )

    for pk in order:
        left = _read(ddb, table, pk)
        assert left is None, f"item {pk!r} still reads {left!r} after its unconditional delete"
    kept = _read(ddb, table, "bystander")
    assert kept == stored["bystander"], f"an item outside the transaction now reads {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
