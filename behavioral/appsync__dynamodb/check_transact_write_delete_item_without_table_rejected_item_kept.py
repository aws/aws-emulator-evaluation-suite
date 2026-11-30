"""transact-write-delete-item-without-table-rejected-item-kept."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-delete-item-without-table-rejected-item-kept"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { noop: String }
type Mutation { retire(ticket: String!, named: Boolean!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

# named=false leaves the one DeleteItem transaction item without its table.
_RESOLVER = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const entry = { operation: 'DeleteItem', key: util.dynamodb.toMapValues({ ticket: ctx.args.ticket }) };
  if (ctx.args.named) {
    entry.table = ctx.env.LEDGER;
  }
  return { operation: 'TransactWriteItems', transactItems: [entry] };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys;
}
"""

_OPERATION = "mutation M($t: String!, $n: Boolean!) { retire(ticket: $t, named: $n) }"


def _swallow_gone(undo, *gone):
    """A cleanup running ``undo`` that treats only the named not-found codes as done."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _window(ctx, cap):
    """A wait length of ``cap`` seconds, kept under the runner's remaining time, floor 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _await(ctx, read, ok, what, cap=120.0):
    """Repeat ``read`` until ``ok`` accepts its value; raise naming ``what`` when time runs out."""
    stop = time.monotonic() + _window(ctx, cap)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(2)


def _drop_table(ctx, ddb, name):
    ddb.delete_table(TableName=name)
    stop = time.monotonic() + _window(ctx, 90.0)
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name} still listed after its delete")
        time.sleep(2)


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _role_pending(errors):
    """True while AppSync cannot yet act through the data source's new role."""
    if not errors:
        return False
    kind, text = errors[0].get("errorType", ""), errors[0].get("message", "")
    return (kind == "Unauthorized" and "assume role" in text) or "security token" in text


def _mutate(ctx, url, api_key, variables):
    """POST the mutation, repeated only while the data source role is still propagating."""
    pause, body = 1.0, None
    for _ in range(10):
        reply = requests.post(
            url, json={"query": _OPERATION, "variables": variables},
            headers={"x-api-key": api_key}, verify=ctx.http_verify, timeout=30,
        )
        assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]!r}"
        body = reply.json()
        if not _role_pending(body.get("errors")):
            return body
        left = ctx.time_left()
        if left is not None and left < 30:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the data source role never became usable; last answer {body!r}")


def _only_error(body):
    """``(errorType, message)`` of the one GraphQL error, request details cut off; success raises."""
    errors = body.get("errors")
    if not errors:
        raise AssertionError(f"expected the mutation to be refused, but it answered {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0]


def _stored(ddb, table, ticket):
    return ddb.get_item(TableName=table, Key={"ticket": {"S": ticket}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems DeleteItem entry must name its table: without one the mutation is refused
    and the item stays in DynamoDB, while the same entry naming the table deletes it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    ledger = ctx.unique_name("sim2real-xsvc-ledger-")
    ledger_arn = ddb.create_table(
        TableName=ledger,
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=marker,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_swallow_gone(lambda: _drop_table(ctx, ddb, ledger), "ResourceNotFoundException"))
    _await(ctx, lambda: ddb.describe_table(TableName=ledger)["Table"]["TableStatus"],
           lambda s: s == "ACTIVE", f"table {ledger}")

    role = ctx.unique_name("sim2real-xsvc-ledger-writer-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
        Tags=marker,
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="delete-ledger",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:DeleteItem", "Resource": ledger_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-ledger-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_swallow_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _await(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables={"LEDGER": ledger})
    appsync.create_data_source(
        apiId=api_id, name="ledger", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": ledger, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="retire", dataSourceName="ledger",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_RESOLVER,
    )
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    warmup, kept = ctx.unique_name("t-warm-"), ctx.unique_name("t-kept-")
    for ticket in (warmup, kept):
        ddb.put_item(TableName=ledger, Item={"ticket": {"S": ticket}, "state": {"S": "open"}})

    control = _mutate(ctx, url, api_key, {"t": warmup, "n": True})
    assert not control.get("errors"), f"a DeleteItem entry naming its table was refused: {control!r}"
    keys = json.loads(control["data"]["retire"])
    assert keys == [{"ticket": warmup}], (
        f"the transaction answered keys {keys!r}, expected the one deleted key"
    )
    assert _stored(ddb, ledger, warmup) is None, "the item deleted through the transaction is still stored"

    refused = _mutate(ctx, url, api_key, {"t": kept, "n": False})
    assert refused.get("data", {}).get("retire") is None, f"a table-less DeleteItem returned data: {refused!r}"
    assert _only_error(refused) == (
        "Code", "TransactDeleteItem requires a DynamoDB table to be provided.",
    ), (
        f"a DeleteItem entry without a table answered {refused!r}"
    )
    assert _stored(ddb, ledger, kept) == {"ticket": {"S": kept}, "state": {"S": "open"}}, (
        f"after the refused delete DynamoDB holds {_stored(ddb, ledger, kept)!r}, expected the open item"
    )

    named = _mutate(ctx, url, api_key, {"t": kept, "n": True})
    assert not named.get("errors"), f"the same delete naming its table was refused: {named!r}"
    assert _stored(ddb, ledger, kept) is None, "the item is still stored after the delete naming its table"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
