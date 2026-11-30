"""appsync-transact-delete-item-missing-key-rejected-and-nothing-written."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-delete-item-missing-key-rejected-and-nothing-written"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { replace(fresh: ID!, stale: ID!, omitKey: Boolean!): Int }
schema { query: Query mutation: Mutation }
"""

_DOC = (
    "mutation R($f: ID!, $s: ID!, $o: Boolean!) { replace(fresh: $f, stale: $s, omitKey: $o) }"
)

# One transaction writes the fresh item and deletes the stale one; omitKey drops the delete's key.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const removal = { table: '@TABLE@', operation: 'DeleteItem' };
  if (!ctx.args.omitKey) {
    removal.key = util.dynamodb.toMapValues({ pk: ctx.args.stale });
  }
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: '@TABLE@',
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ pk: ctx.args.fresh }),
        attributeValues: util.dynamodb.toMapValues({ origin: ctx.args.stale }),
      },
      removal,
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.length;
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
    iam.delete_role_policy(RoleName=role, PolicyName="replace-items")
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


def _replace(ctx, url: str, api_key: str, fresh: str, stale: str, omit_key: bool) -> dict:
    reply = requests.post(
        ctx.endpoint_url(url),
        json={"query": _DOC, "variables": {"f": fresh, "s": stale, "o": omit_key}},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _first_replace(ctx, url: str, api_key: str, fresh: str, stale: str) -> dict:
    """The control mutation, repeated while AppSync cannot yet assume the new service role."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause = 2.0
    for _ in range(9):
        body = _replace(ctx, url, api_key, fresh, stale, False)
        kinds = [e.get("errorType") for e in body.get("errors") or []]
        if "Unauthorized" not in kinds or time.monotonic() > deadline:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _read(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems DeleteItem item must carry its key: without one the mutation fails
    and the transaction's other write is not applied, while the same request with a key commits.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-txkey-")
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
    for pk in ("old-one", "old-two"):
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "phase": {"S": "seeded"}})

    role = ctx.unique_name("sim2real-xsvc-txkey-")[:64]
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
        PolicyName="replace-items",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["dynamodb:PutItem", "dynamodb:DeleteItem"],
                        "Resource": table_arn,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txkey-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "replace_" + ctx.unique_name("s").replace("-", "_")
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
        fieldName="replace",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="replace"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real replace")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address, only {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    control = _first_replace(ctx, url, api_key, "new-one", "old-one")
    assert "errors" not in control, f"the keyed transaction reported errors: {control.get('errors')!r}"
    assert control["data"] == {"replace": 2}, f"the keyed transaction returned {control['data']!r}"
    assert _read(ddb, table, "old-one") is None, "the keyed DeleteItem left its item in place"
    written = _read(ddb, table, "new-one")
    assert written == {"pk": {"S": "new-one"}, "origin": {"S": "old-one"}}, (
        f"the keyed transaction's PutItem stored {written!r}"
    )

    refused = _replace(ctx, url, api_key, "new-two", "old-two", True)
    assert refused.get("data") == {"replace": None}, f"the keyless mutation returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the keyless DeleteItem, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    expected = ("Code", "TransactDeleteItem requires a key to be provided")
    assert got == expected, f"keyless DeleteItem: expected {expected!r}, got {got!r}"

    assert _read(ddb, table, "new-two") is None, "the refused transaction still applied its PutItem"
    survivor = _read(ddb, table, "old-two")
    assert survivor == {"pk": {"S": "old-two"}, "phase": {"S": "seeded"}}, (
        f"the item the keyless DeleteItem aimed at now reads {survivor!r}"
    )

    retried = _replace(ctx, url, api_key, "new-two", "old-two", False)
    assert "errors" not in retried, f"the keyed retry reported errors: {retried.get('errors')!r}"
    assert _read(ddb, table, "old-two") is None, "the keyed retry did not delete its item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
