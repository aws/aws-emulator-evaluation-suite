"""transact-write-without-conditions-applies-put-update-and-delete."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-without-conditions-applies-put-update-and-delete"
GROUP = "dynamodb-transactions"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation {
  shuffle(fresh: ID!, replaced: ID!, bumped: ID!, removed: ID!, missing: ID!): [String]
}
schema { query: Query mutation: Mutation }
"""

_SHUFFLE = (
    "mutation M($f: ID!, $r: ID!, $b: ID!, $d: ID!, $m: ID!) "
    "{ shuffle(fresh: $f, replaced: $r, bumped: $b, removed: $d, missing: $m) }"
)

# No request item carries a condition: each write applies whatever the item's current state.
_RESOLVER_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const table = '__TABLE__';
  const a = ctx.args;
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table,
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ pk: a.fresh }),
        attributeValues: util.dynamodb.toMapValues({ shade: 'teal' }),
      },
      {
        table,
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ pk: a.replaced }),
        attributeValues: util.dynamodb.toMapValues({ shade: 'amber' }),
      },
      {
        table,
        operation: 'UpdateItem',
        key: util.dynamodb.toMapValues({ pk: a.bumped }),
        update: {
          expression: 'SET shade = :s ADD hits :one',
          expressionValues: util.dynamodb.toMapValues({ ':s': 'plum', ':one': 1 }),
        },
      },
      {
        table,
        operation: 'DeleteItem',
        key: util.dynamodb.toMapValues({ pk: a.removed }),
      },
      {
        table,
        operation: 'DeleteItem',
        key: util.dynamodb.toMapValues({ pk: a.missing }),
      },
    ],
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
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, held under what the runner has left, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="transact-writes")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _schema_ready(ctx, appsync, api_id: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"the schema did not build: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the schema build was still {state['status']!r} at the deadline")
        time.sleep(2)


def _call(ctx, url: str, api_key: str, variables: dict) -> dict:
    target, headers = ctx.endpoint_route(url)
    reply = requests.post(
        target,
        json={"query": _SHUFFLE, "variables": variables},
        headers={"x-api-key": api_key, **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _role_not_ready(body: dict) -> bool:
    """True for the answers AppSync gives while its new service role is not yet usable."""
    for err in body.get("errors") or []:
        kind = err.get("errorType") or ""
        text = err.get("message") or ""
        if kind == "Unauthorized" and "assume role" in text:
            return True
        if kind.startswith("DynamoDB:") and ("security token" in text or "not authorized" in text):
            return True
    return False


def _call_once_role_works(ctx, url: str, api_key: str, variables: dict) -> dict:
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause = 2.0
    for _ in range(10):
        body = _call(ctx, url, api_key, variables)
        if not _role_not_ready(body) or time.monotonic() > deadline:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _read(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems resolver whose items carry no condition puts, overwrites, updates and
    deletes regardless of each item's state, and returns the keys in request order.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-txnc-")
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

    keys = {
        "fresh": "n-fresh",
        "replaced": "n-replaced",
        "bumped": "n-bumped",
        "removed": "n-removed",
        "missing": "n-missing",
    }
    ddb.put_item(TableName=table, Item={
        "pk": {"S": keys["replaced"]}, "shade": {"S": "grey"}, "legacy": {"BOOL": True},
    })
    ddb.put_item(TableName=table, Item={
        "pk": {"S": keys["bumped"]}, "shade": {"S": "grey"}, "hits": {"N": "4"},
        "note": {"S": "kept"},
    })
    ddb.put_item(TableName=table, Item={"pk": {"S": keys["removed"]}, "shade": {"S": "grey"}})

    role = ctx.unique_name("sim2real-xsvc-txnc-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="transact-writes",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"],
                "Resource": table_arn,
            }],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txnc-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "ledger_" + ctx.unique_name("t").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="shuffle",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_RESOLVER_CODE.replace("__TABLE__", table),
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="shuffle"),
        "NotFoundException",
    ))
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real transact")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"
    ))
    url = (api.get("uris") or {}).get("GRAPHQL")
    assert url, f"the API published no GRAPHQL address: {api.get('uris')!r}"

    variables = {"f": keys["fresh"], "r": keys["replaced"], "b": keys["bumped"],
                 "d": keys["removed"], "m": keys["missing"]}
    body = _call_once_role_works(ctx, url, api_key, variables)
    assert not body.get("errors"), f"the transaction reported errors: {body.get('errors')!r}"
    returned = (body.get("data") or {}).get("shuffle")
    expected_keys = [keys["fresh"], keys["replaced"], keys["bumped"], keys["removed"], keys["missing"]]
    assert returned == expected_keys, (
        f"the transaction returned keys {returned!r}, expected {expected_keys!r} in request order"
    )

    fresh = _read(ddb, table, keys["fresh"])
    assert fresh == {"pk": {"S": keys["fresh"]}, "shade": {"S": "teal"}}, (
        f"the new item reads {fresh!r}"
    )
    replaced = _read(ddb, table, keys["replaced"])
    assert replaced == {"pk": {"S": keys["replaced"]}, "shade": {"S": "amber"}}, (
        f"the overwritten item reads {replaced!r}, expected the put to replace it whole"
    )
    bumped = _read(ddb, table, keys["bumped"])
    assert bumped == {
        "pk": {"S": keys["bumped"]}, "shade": {"S": "plum"}, "hits": {"N": "5"}, "note": {"S": "kept"},
    }, f"the updated item reads {bumped!r}"
    removed = _read(ddb, table, keys["removed"])
    assert removed is None, f"the deleted item still reads {removed!r}"
    missing = _read(ddb, table, keys["missing"])
    assert missing is None, f"deleting an absent key created {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
