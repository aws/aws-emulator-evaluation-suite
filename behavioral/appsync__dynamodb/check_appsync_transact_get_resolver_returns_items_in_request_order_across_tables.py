"""appsync-transact-get-resolver-returns-items-in-request-order-across-tables."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-get-resolver-returns-items-in-request-order-across-tables"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  ledger(first: String!, second: String!, third: String!): AWSJSON
}
schema { query: Query }
"""

#: Three request items over two tables: the first projected, the third naming a key never written.
RESOLVER = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return ddb.transactGet({ items: [
    { table: %(accounts)s, key: { id: ctx.args.first }, projection: ['id', 'owner'] },
    { table: %(balances)s, key: { id: ctx.args.second } },
    { table: %(accounts)s, key: { id: ctx.args.third } },
  ]});
}
export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { outcome: ctx.result === undefined ? null : ctx.result, failure };
}
"""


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


def _table(ctx, ddb, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return name


def _service_role(ctx, iam, table_arns: list[str]) -> str:
    """A role AppSync assumes, allowed to read items from exactly ``table_arns``."""
    name = ctx.unique_name("sim2real-xsvc-tget-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="read-items")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-items", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arns}],
    }))
    return arn


def _graphql(ctx, url: str, document: str, variables: dict) -> dict:
    """POST a SigV4-signed GraphQL document to the API's published endpoint; return the body."""
    target, extra = ctx.endpoint_route(url)
    body = json.dumps({"query": document, "variables": variables})
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="POST", url=target, data=body,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    resp = requests.post(target, data=body, headers={**dict(signed.headers), **extra},
                         verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"GraphQL POST answered HTTP {resp.status_code}: {resp.text[:400]!r}"
    return resp.json()


def _field(ctx, url: str, document: str, variables: dict, field: str) -> dict:
    """The resolver's ``{outcome, failure}`` object, retrying while the new role propagates."""
    for attempt in range(8):
        reply = _graphql(ctx, url, document, variables)
        assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
        value = json.loads(reply["data"][field])
        if value["failure"] is None:
            return value
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the transactGet resolver kept failing: {value['failure']!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A transactGet resolver reads items from two tables in one transaction: results follow
    request order, a projection trims only its own item, and an unwritten key yields an empty item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    asy = ctx.client("appsync")

    accounts = _table(ctx, ddb, "sim2real-xsvc-tget-acct-")
    balances = _table(ctx, ddb, "sim2real-xsvc-tget-bal-")
    for name in (accounts, balances):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arns = [f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{t}" for t in (accounts, balances)]
    role_arn = _service_role(ctx, iam, arns)

    api = asy.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-tget-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: asy.delete_graphql_api(apiId=api_id), "NotFoundException"))

    asy.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + min(120.0, ctx.time_left() or 120.0)
    while True:
        status = asy.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    asy.create_data_source(
        apiId=api_id, name="ledger", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": accounts, "awsRegion": ctx.region},
    )
    asy.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ledger", kind="UNIT", dataSourceName="ledger",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER % {"accounts": json.dumps(accounts), "balances": json.dumps(balances)},
    )

    ddb.put_item(TableName=accounts, Item={
        "id": {"S": "acct-7"}, "owner": {"S": "Mateo"}, "pin": {"S": "4417"},
    })
    ddb.put_item(TableName=balances, Item={
        "id": {"S": "bal-7"}, "cents": {"N": "12050"}, "currency": {"S": "EUR"},
    })

    got = _field(
        ctx, api["uris"]["GRAPHQL"],
        "query Q($a: String!, $b: String!, $c: String!) { ledger(first: $a, second: $b, third: $c) }",
        {"a": "acct-7", "b": "bal-7", "c": "acct-never-written"}, "ledger",
    )["outcome"]

    assert got["cancellationReasons"] is None, (
        f"a successful transaction reported cancellation reasons {got['cancellationReasons']!r}"
    )
    items = got["items"]
    assert isinstance(items, list) and len(items) == 3, f"expected 3 positional results, got {items!r}"
    assert items[0] == {"id": "acct-7", "owner": "Mateo"}, (
        f"the projected first item came back as {items[0]!r}; the projection names only id and owner"
    )
    assert items[1] == {"id": "bal-7", "cents": 12050, "currency": "EUR"}, (
        f"the unprojected second item, from the other table, came back as {items[1]!r}"
    )
    assert items[2] == {}, f"the key never written came back as {items[2]!r}, expected an empty item"

    stored = ddb.get_item(TableName=accounts, Key={"id": {"S": "acct-7"}}, ConsistentRead=True)["Item"]
    assert stored["pin"] == {"S": "4417"}, (
        f"the attribute the projection left out is no longer stored: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
