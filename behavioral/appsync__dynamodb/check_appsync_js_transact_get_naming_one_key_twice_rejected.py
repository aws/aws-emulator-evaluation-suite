"""appsync-js-transact-get-naming-one-key-twice-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-get-naming-one-key-twice-rejected"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { fetchMany(ids: [ID!]!): AWSJSON }
schema { query: Query }
"""

FETCH = "query F($ids: [ID!]!) { fetchMany(ids: $ids) }"

# Every id becomes one TransactGetItems request item on the same table, in argument order.
RESOLVER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const reads = [];
  for (const id of ctx.args.ids) {
    reads.push({ table: '__TABLE__', key: util.dynamodb.toMapValues({ sku: id }) });
  }
  return { operation: 'TransactGetItems', transactItems: reads };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.items;
}
"""

# DynamoDB refuses a transaction whose request items name the same item twice.
REPEATED_TYPE = "DynamoDB:DynamoDbException"
REPEATED_MESSAGE = "Transaction request cannot include multiple operations on one item"
PROPAGATING = ("not authorized", "security token included in the request is invalid")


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


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _wait_schema(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it settles, inside the check's own budget."""
    stop = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            return
        assert status["status"] != "FAILED", f"schema build failed: {status!r}"
        assert time.monotonic() < stop, f"schema build never settled: {status!r}"
        time.sleep(2)


def _post(ctx, url: str, api_key: str, ids: list) -> dict:
    """POST the fetchMany query and return the decoded GraphQL body."""
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": FETCH, "variables": {"ids": ids}},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _post_when_role_usable(ctx, url: str, api_key: str, ids: list) -> dict:
    """The first read, repeated with backoff while the fresh role is not yet assumable."""
    pause = 1.0
    body = {}
    for _ in range(8):
        body = _post(ctx, url, api_key, ids)
        errors = body.get("errors") or []
        # A role created moments ago is refused in these forms until IAM has propagated it.
        if not any(e.get("errorType") == "Unauthorized"
                   or any(m in (e.get("message") or "") for m in PROPAGATING) for e in errors):
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _only_error(body: dict) -> tuple:
    """``(errorType, message)`` of the single GraphQL error, cut before any service suffix."""
    errors = body.get("errors")
    if not errors:
        raise AssertionError(f"expected the read to be refused, but it answered {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactGetItems resolver whose request items name one key twice is refused whole and
    returns no item, while the same resolver reading two distinct keys returns both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactGetItems.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-tgdup-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-tgdup-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-skus",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-skus"), "NoSuchEntity"
    ))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-tgdup-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    _wait_schema(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="skus",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="skus"), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="fetchMany",
        dataSourceName="skus",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER.replace("__TABLE__", table),
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="fetchMany"),
        "NotFoundException",
    ))
    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException"
    ))
    url = api.get("uris", {}).get("GRAPHQL")
    assert url, f"the API published no GRAPHQL address: {api.get('uris')!r}"

    ddb.put_item(TableName=table, Item={"sku": {"S": "lamp"}, "stock": {"N": "3"}})
    ddb.put_item(TableName=table, Item={"sku": {"S": "desk"}, "stock": {"N": "8"}})

    control = _post_when_role_usable(ctx, url, key_id, ["lamp", "desk"])
    assert not control.get("errors"), f"reading two distinct keys was refused: {control!r}"
    assert json.loads(control["data"]["fetchMany"]) == [
        {"sku": "lamp", "stock": 3},
        {"sku": "desk", "stock": 8},
    ], f"reading two distinct keys answered {control['data']!r}"

    repeated = _post(ctx, url, key_id, ["lamp", "lamp"])
    assert repeated.get("data") == {"fetchMany": None}, (
        f"a read naming one key twice still returned data: {repeated.get('data')!r}"
    )
    got = _only_error(repeated)
    assert got == (REPEATED_TYPE, REPEATED_MESSAGE), (
        f"a read naming one key twice: expected {(REPEATED_TYPE, REPEATED_MESSAGE)!r}, got {got!r}"
    )

    # A repeated key beside a distinct one is refused the same way: the whole read fails.
    mixed = _post(ctx, url, key_id, ["desk", "lamp", "desk"])
    assert mixed.get("data") == {"fetchMany": None}, (
        f"a read repeating one of three keys still returned data: {mixed.get('data')!r}"
    )
    got = _only_error(mixed)
    assert got == (REPEATED_TYPE, REPEATED_MESSAGE), (
        f"a read repeating one of three keys: expected {(REPEATED_TYPE, REPEATED_MESSAGE)!r}, "
        f"got {got!r}"
    )

    again = _post(ctx, url, key_id, ["desk", "lamp"])
    assert not again.get("errors"), f"the distinct-key read after the refusals was refused: {again!r}"
    assert json.loads(again["data"]["fetchMany"]) == [
        {"sku": "desk", "stock": 8},
        {"sku": "lamp", "stock": 3},
    ], f"the distinct-key read after the refusals answered {again['data']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
