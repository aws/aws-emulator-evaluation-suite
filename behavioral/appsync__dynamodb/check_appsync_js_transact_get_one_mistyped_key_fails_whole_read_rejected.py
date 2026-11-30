"""appsync-js-transact-get-one-mistyped-key-fails-whole-read-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-get-one-mistyped-key-fails-whole-read-rejected"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Query { pick(orderId: ID!, personIds: [ID!]!, numericKey: Boolean!): AWSJSON }
schema { query: Query }
"""

# numericKey appends one more item whose key is a number, where both tables key on a string.
_CODE = """
import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const items = [{ table: ctx.env.ORDERS, key: { id: ctx.args.orderId }, projection: ['id', 'total'] }];
  ctx.args.personIds.forEach((id) => items.push({ table: ctx.env.PEOPLE, key: { id } }));
  if (ctx.args.numericKey) {
    items.push({ table: ctx.env.PEOPLE, key: { id: 42 } });
  }
  return ddb.transactGet({ items });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { items: ctx.result.items, reasons: ctx.result.cancellationReasons };
}
"""

_QUERY = (
    "query P($o: ID!, $p: [ID!]!, $n: Boolean!) "
    "{ pick(orderId: $o, personIds: $p, numericKey: $n) }"
)


def _guard(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait(read, done, what, budget_s=120.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when out of time."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _drop_api(appsync, api_id):
    appsync.delete_graphql_api(apiId=api_id)

    def gone():
        try:
            appsync.get_graphql_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _wait(gone, bool, f"deletion of GraphQL API {api_id}", budget_s=60.0)


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _table(ctx, ddb, kind, tag_list):
    name = ctx.unique_name(f"sim2real-xsvc-{kind}-")
    arn = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag_list,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_guard(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn






def _propagating(error):
    """True for the answers a just-created data-source role gives before IAM has propagated it."""
    message = error.get("message", "")
    if error.get("errorType") == "Unauthorized":
        return message.startswith("Unable to assume role")
    return error.get("errorType") == "DynamoDB:DynamoDbException" and message.startswith(
        "The security token included in the request is invalid."
    )


def _ask(ctx, url, key, query, variables):
    """One GraphQL POST, repeated only while the new data-source role is still propagating."""
    last = None
    pause = 2.0
    for _ in range(10):
        try:
            resp = requests.post(
                url, json={"query": query, "variables": variables},
                headers={"x-api-key": key}, verify=ctx.http_verify, timeout=30,
            )
        except requests.ConnectionError as exc:
            last = {"connection": str(exc)[:200]}
        else:
            assert resp.status_code == 200, (
                f"GraphQL POST answered {resp.status_code}: {resp.text[:400]!r}"
            )
            last = resp.json()
            errors = last.get("errors") or []
            if not errors or not _propagating(errors[0]):
                return last
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError(f"AppSync never assumed the data-source role; last answer {last!r}")


def _answer(ctx, url, key, query, variables):
    """The data of a GraphQL request that must succeed."""
    body = _ask(ctx, url, key, query, variables)
    assert not body.get("errors"), f"the request {variables!r} was refused: {body!r}"
    return body

def _refusal(answer):
    """``(errorType, message)`` of the one GraphQL error, the message cut before its request id.

    A success raises, naming what came back.
    """
    errors = answer.get("errors")
    if not errors:
        raise AssertionError(f"expected one GraphQL error, but the call succeeded: {answer!r}")
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    return errors[0]["errorType"], errors[0]["message"].split(" (Service: ")[0]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's transactGet returns items in request order, projected, empty where absent
    and reading a write at once; one mistyped key refuses the whole read, returning no item.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/dynamodb-transactgetitems.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    orders, orders_arn = _table(ctx, ddb, "orders", tag_list)
    people, people_arn = _table(ctx, ddb, "people", tag_list)

    role = ctx.unique_name("sim2real-xsvc-orders-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag_list,
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: _drop_role(iam, role), "NoSuchEntity"))
    # TransactGetItems is authorized by dynamodb:GetItem on each table it reads.
    iam.put_role_policy(
        RoleName=role,
        PolicyName="transact-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem",
                           "Resource": [orders_arn, people_arn]}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-orders-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guard(lambda: _drop_api(appsync, api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    schema = _wait(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "FAILED"),
        "schema creation",
    )
    assert schema["status"] == "SUCCESS", f"schema creation ended {schema!r}"
    appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables={"ORDERS": orders, "PEOPLE": people}
    )
    appsync.create_data_source(
        apiId=api_id, name="orders", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": orders, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="pick", dataSourceName="orders",
        kind="UNIT", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    order, alice, nobody = ctx.unique_name("order-"), ctx.unique_name("alice-"), ctx.unique_name("nobody-")
    ddb.put_item(TableName=orders, Item={
        "id": {"S": order}, "total": {"N": "250"}, "status": {"S": "open"},
    })
    ddb.put_item(TableName=people, Item={
        "id": {"S": alice}, "name": {"S": "Alice"}, "tier": {"N": "2"},
    })
    good = {"o": order, "p": [nobody, alice], "n": False}

    first = _answer(ctx, url, key, _QUERY, good)
    got = json.loads(first["data"]["pick"])
    # The key with no item keeps its slot, as an empty object.
    assert got["items"] == [
        {"id": order, "total": 250}, {}, {"id": alice, "name": "Alice", "tier": 2},
    ], f"transactGet answered items {got['items']!r}"
    assert got["reasons"] is None, f"a successful transactGet carried cancellation reasons {got!r}"

    # TransactGetItems reads are strongly consistent, so a write is visible to the next read.
    ddb.update_item(
        TableName=orders, Key={"id": {"S": order}},
        UpdateExpression="SET #t = :t", ExpressionAttributeNames={"#t": "total"},
        ExpressionAttributeValues={":t": {"N": "275"}},
    )
    fresh = _ask(ctx, url, key, _QUERY, good)
    assert not fresh.get("errors"), f"the repeated transactGet was refused: {fresh!r}"
    assert json.loads(fresh["data"]["pick"])["items"][0] == {"id": order, "total": 275}, (
        f"the read after the write answered {fresh!r}; expected the new total 275"
    )

    refused = _ask(ctx, url, key, _QUERY, {**good, "n": True})
    assert refused["data"]["pick"] is None, f"the refused transactGet still returned {refused!r}"
    assert _refusal(refused) == (
        "DynamoDB:TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, None, None, ValidationError]",
    ), f"one mistyped key among four answered {refused!r}"

    again = _ask(ctx, url, key, _QUERY, good)
    assert not again.get("errors"), f"the well-typed transactGet was refused after: {again!r}"
    assert json.loads(again["data"]["pick"])["items"][2] == {"id": alice, "name": "Alice", "tier": 2}, (
        f"the well-typed transactGet answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
