"""transact-delete-item-without-table-rejected-and-changes-nothing."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-delete-item-without-table-rejected-and-changes-nothing"
GROUP = "js-transact-requests"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { health: String }
type Mutation {
  dropNamed(victim: String!, id: String!): String
  dropUnnamed(victim: String!, id: String!): String
}
schema { query: Query mutation: Mutation }
"""

ACTIONS = ["dynamodb:PutItem", "dynamodb:DeleteItem"]

# One transaction: a PutItem of a new item, then a DeleteItem of the victim item.
HANDLER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const removal = { operation: 'DeleteItem', key: util.dynamodb.toMapValues({ id: ctx.args.victim }) };
  %EXTRA%
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: '%TABLE%',
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ id: ctx.args.id }),
        attributeValues: util.dynamodb.toMapValues({ via: 'transaction' }),
      },
      removal,
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys[0].id;
}
"""

TABLE_FIELD = "removal.table = '%TABLE%';"


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _make_table(ctx: Any, ddb: Any) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-txdel-")
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _make_role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role AppSync assumes, with an inline grant on the one table."""
    name = ctx.unique_name("sim2real-xsvc-txdel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ACTIONS, "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="writes", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="writes"), "NoSuchEntity"))
    return arn


def _make_api(ctx: Any, appsync: Any) -> tuple[str, str, str]:
    """An API-key GraphQL API with SCHEMA active; returns its id, GraphQL URL and key."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-txdel-api-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, expires=int(time.time()) + 2 * 86400)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    status: dict = {}
    while time.monotonic() < deadline:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"], key
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        time.sleep(2)
    raise AssertionError(f"schema did not become active: {status!r}")


def _attach(ctx: Any, appsync: Any, api_id: str, field: str, code: str) -> None:
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="writes",
                            kind="UNIT", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName=field), "NotFoundException"))


def _post(ctx: Any, url: str, key: str, query: str, variables: dict) -> dict:
    """One GraphQL request to the published endpoint, authenticated by the API key."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(ctx.endpoint_url(url), data=body, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})
    tls = _tls(ctx.http_verify)
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": exc.read().decode(errors="replace")}


def _until_role_usable(ctx: Any, url: str, key: str, query: str, variables: dict) -> dict:
    """Send ``query``, resending while the new role cannot yet be assumed by AppSync."""
    answer: dict = {}
    for attempt in range(10):
        answer = _post(ctx, url, key, query, variables)
        text = json.dumps(answer.get("errors") or []).lower()
        if "assume" not in text and "not authorized" not in text:
            return answer
        if _time_left(ctx) < 30:
            break
        time.sleep(min(2 * 2 ** attempt, 16, max(1.0, _time_left(ctx) - 30)))
    return answer


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A DeleteItem item in a TransactWriteItems request requires its table: without one the whole
    transaction is refused, deleting and putting nothing; with the table named, both writes land.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(apiId=api_id, name="writes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="writes"), "NotFoundException"))
    code = HANDLER.replace("%EXTRA%", TABLE_FIELD).replace("%TABLE%", table)
    _attach(ctx, appsync, api_id, "dropNamed", code)
    _attach(ctx, appsync, api_id, "dropUnnamed", HANDLER.replace("%EXTRA%", "").replace("%TABLE%", table))

    named_victim, unnamed_victim = ctx.unique_name("victim-a-"), ctx.unique_name("victim-b-")
    for victim in (named_victim, unnamed_victim):
        ddb.put_item(TableName=table, Item={"id": {"S": victim}, "state": {"S": "seeded"}})

    def stored(item_id: str) -> dict | None:
        return ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True).get("Item")

    named_id, unnamed_id = ctx.unique_name("new-a-"), ctx.unique_name("new-b-")
    doc = "mutation M($v: String!, $id: String!) { %s(victim: $v, id: $id) }"
    ok = _until_role_usable(ctx, url, key, doc % "dropNamed", {"v": named_victim, "id": named_id})
    assert ok.get("data") == {"dropNamed": named_id} and not ok.get("errors"), (
        f"the transaction whose DeleteItem names its table answered {ok!r}")
    assert stored(named_victim) is None, f"the named DeleteItem left {stored(named_victim)!r}"
    assert stored(named_id) == {"id": {"S": named_id}, "via": {"S": "transaction"}}, (
        f"the named transaction stored {stored(named_id)!r}")

    refused = _post(ctx, url, key, doc % "dropUnnamed", {"v": unnamed_victim, "id": unnamed_id})
    got = [(e.get("errorType"), e.get("message")) for e in refused.get("errors") or []]
    assert got == [("Code", "TransactDeleteItem requires a DynamoDB table to be provided.")], f"the DeleteItem without a table answered {refused!r}"
    assert refused.get("data") == {"dropUnnamed": None}, f"refused mutation returned data {refused.get('data')!r}"
    assert stored(unnamed_victim) == {"id": {"S": unnamed_victim}, "state": {"S": "seeded"}}, (
        f"the refused transaction changed its victim to {stored(unnamed_victim)!r}")
    assert stored(unnamed_id) is None, f"the refused transaction still stored {stored(unnamed_id)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
