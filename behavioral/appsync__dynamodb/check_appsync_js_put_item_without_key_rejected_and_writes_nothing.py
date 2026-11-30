"""appsync-js-put-item-without-key-rejected-and-writes-nothing."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-put-item-without-key-rejected-and-writes-nothing"
GROUP = "js-dynamodb-putitem"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Note { id: ID! body: String }
type Query { noop: String }
type Mutation {
  saveNote(id: ID!, body: String!): Note
  saveWithoutKey(id: ID!, body: String!): Note
  saveKeyOnly(id: ID!): Note
}
schema { query: Query mutation: Mutation }
"""

# Each handler forwards a data-source error to the caller unchanged.
_RESPONSE = """
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

HANDLERS = {
    "saveNote": """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: util.dynamodb.toMapValues({ body: ctx.args.body }),
  };
}
""" + _RESPONSE,
    "saveWithoutKey": """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    attributeValues: util.dynamodb.toMapValues({ id: ctx.args.id, body: ctx.args.body }),
  };
}
""" + _RESPONSE,
    "saveKeyOnly": """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'PutItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }) };
}
""" + _RESPONSE,
}

MISSING_KEY_TYPE = "Code"
MISSING_KEY_MESSAGE = "PutItem requires a key to be provided."


def _gone(fn, *codes: str):
    """Run a delete; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _deadline(ctx, cap_s: float) -> float:
    return time.monotonic() + max(15.0, min(cap_s, (ctx.time_left() or 300.0) - 60.0))


def _make_table(ctx, ddb) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-notes-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_gone(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, made["TableDescription"]["TableArn"]


def _make_role(ctx, iam, table_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-notes-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": [table_arn]}]}
    iam.put_role_policy(RoleName=name, PolicyName="put-notes", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-notes"), "NoSuchEntity"))
    return arn


def _make_api(ctx, appsync) -> tuple[str, str, str]:
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-notes-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = _deadline(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < stop, f"schema creation never finished: {status!r}"
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    return api_id, api["uris"]["GRAPHQL"], key


def _tls(verify: Any) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, key: str, query: str, variables: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        ctx.endpoint_url(url), method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def _settled(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """Send until the API key and the data-source role are usable, at most 10 tries."""
    stop = _deadline(ctx, 120.0)
    pause = 1.0
    for _ in range(10):
        status, body = _post(ctx, url, key, query, variables)
        errors = body.get("errors") or []
        kinds = {e.get("errorType") or "" for e in errors}
        # A fresh role is refused ("Unable to assume role", or its first session token rejected)
        # until IAM has propagated it.
        stale_token = any((e.get("message") or "").startswith(
            "The security token included in the request is invalid") for e in errors)
        warming = (status == 401 or stale_token
                   or bool(kinds & {"Unauthorized", "DynamoDB:AccessDeniedException"}))
        if not warming or time.monotonic() > stop:
            assert status == 200, f"GraphQL answered HTTP {status}: {body!r}"
            return body
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the API never became usable; last answer {status} {body!r}")


def _stored(ddb, table: str, note_id: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"id": {"S": note_id}}, ConsistentRead=True).get("Item")


def _stored_ids(ddb, table: str) -> set[str]:
    """Every key the table holds, read with a strongly consistent scan."""
    ids: set[str] = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        ids.update(item["id"]["S"] for item in page["Items"])
    return ids


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's PutItem request with no key is refused and writes no item, while the same
    item with its key is stored, and a key with no attributeValues stores the key alone.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-resolver-reference-dynamodb.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(
        apiId=api_id, name="notes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, code in HANDLERS.items():
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="notes",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code)

    keyed = _settled(ctx, url, key,
                     "mutation($i: ID!, $b: String!) { saveNote(id: $i, body: $b) { id body } }",
                     {"i": "with-key", "b": "kept"})
    assert not keyed.get("errors"), f"the keyed PutItem was refused: {keyed!r}"
    assert keyed["data"]["saveNote"] == {"id": "with-key", "body": "kept"}, (
        f"the keyed PutItem returned {keyed['data']!r}")
    assert _stored(ddb, table, "with-key") == {"id": {"S": "with-key"}, "body": {"S": "kept"}}, (
        f"DynamoDB holds {_stored(ddb, table, 'with-key')!r} for the keyed write")

    refused = _settled(ctx, url, key,
                       "mutation($i: ID!, $b: String!) { saveWithoutKey(id: $i, body: $b) { id body } }",
                       {"i": "no-key", "b": "lost"})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one error for the keyless PutItem, got {refused!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == (MISSING_KEY_TYPE, MISSING_KEY_MESSAGE), f"the keyless PutItem answered {got!r}"
    assert (refused.get("data") or {}).get("saveWithoutKey") is None, (
        f"the keyless PutItem still returned data: {refused!r}")
    held = _stored_ids(ddb, table)
    assert held == {"with-key"}, (
        f"after the keyless write the table must hold only the keyed item; it holds ids {sorted(held)!r}")

    bare = _settled(ctx, url, key, "mutation($i: ID!) { saveKeyOnly(id: $i) { id body } }",
                    {"i": "key-only"})
    assert not bare.get("errors"), f"a PutItem with a key and no attributeValues was refused: {bare!r}"
    assert bare["data"]["saveKeyOnly"] == {"id": "key-only", "body": None}, (
        f"the key-only PutItem returned {bare['data']!r}")
    assert _stored(ddb, table, "key-only") == {"id": {"S": "key-only"}}, (
        f"DynamoDB holds {_stored(ddb, table, 'key-only')!r} for the key-only write")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
