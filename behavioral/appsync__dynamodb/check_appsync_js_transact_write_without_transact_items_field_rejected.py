"""appsync-js-transact-write-without-transact-items-field-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-without-transact-items-field-rejected"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { unused: String }
type Mutation { stock(bin: ID!, omit: Boolean!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

STOCK = "mutation S($b: ID!, $o: Boolean!) { stock(bin: $b, omit: $o) }"

# omit drops the transactItems field from the request object; otherwise it holds one PutItem.
RESOLVER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  if (ctx.args.omit) {
    return { operation: 'TransactWriteItems' };
  }
  return {
    operation: 'TransactWriteItems',
    transactItems: [{
      table: '__TABLE__',
      operation: 'PutItem',
      key: util.dynamodb.toMapValues({ bin: ctx.args.bin }),
      attributeValues: util.dynamodb.toMapValues({ count: 12 }),
    }],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys;
}
"""

MISSING = ("Code", "TransactWriteItems requires a transactItems to be provided.")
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


def _stock(ctx, url: str, api_key: str, bin_id: str, omit: bool) -> dict:
    """POST the stock mutation and return the decoded GraphQL body."""
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": STOCK, "variables": {"b": bin_id, "o": omit}},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _stock_when_role_usable(ctx, url: str, api_key: str, bin_id: str) -> dict:
    """The first full write, repeated with backoff while the fresh role is not yet assumable."""
    pause = 1.0
    body = {}
    for _ in range(8):
        body = _stock(ctx, url, api_key, bin_id, False)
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
        raise AssertionError(f"expected the write to be refused, but it answered {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems request object with no transactItems field is refused and writes
    nothing, while the same resolver with one PutItem request item writes that item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-twnone-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "bin", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "bin", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-twnone-")[:64]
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
        PolicyName="stock-bins",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="stock-bins"), "NoSuchEntity"
    ))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-twnone-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    _wait_schema(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="bins",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="bins"), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="stock",
        dataSourceName="bins",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER.replace("__TABLE__", table),
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="stock"),
        "NotFoundException",
    ))
    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException"
    ))
    url = api.get("uris", {}).get("GRAPHQL")
    assert url, f"the API published no GRAPHQL address: {api.get('uris')!r}"

    control = _stock_when_role_usable(ctx, url, key_id, "bin-a")
    assert not control.get("errors"), f"the write with one request item was refused: {control!r}"
    assert json.loads(control["data"]["stock"]) == [{"bin": "bin-a"}], (
        f"the write with one request item answered {control['data']!r}"
    )
    first = ddb.get_item(TableName=table, Key={"bin": {"S": "bin-a"}}, ConsistentRead=True)
    assert first.get("Item") == {"bin": {"S": "bin-a"}, "count": {"N": "12"}}, (
        f"the write with one request item stored {first.get('Item')!r}"
    )

    refused = _stock(ctx, url, key_id, "bin-b", True)
    assert refused.get("data") == {"stock": None}, (
        f"a write with no transactItems field still returned data: {refused.get('data')!r}"
    )
    got = _only_error(refused)
    assert got == MISSING, f"a write with no transactItems field: expected {MISSING!r}, got {got!r}"
    untouched = ddb.get_item(TableName=table, Key={"bin": {"S": "bin-b"}}, ConsistentRead=True)
    assert "Item" not in untouched, f"the refused write still stored {untouched['Item']!r}"

    again = _stock(ctx, url, key_id, "bin-b", False)
    assert not again.get("errors"), f"the full write after the refusal was refused: {again!r}"
    stored = ddb.get_item(TableName=table, Key={"bin": {"S": "bin-b"}}, ConsistentRead=True)
    assert stored.get("Item") == {"bin": {"S": "bin-b"}, "count": {"N": "12"}}, (
        f"the full write after the refusal stored {stored.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
