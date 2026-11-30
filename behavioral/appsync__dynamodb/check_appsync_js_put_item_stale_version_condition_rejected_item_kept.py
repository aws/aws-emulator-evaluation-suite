"""appsync-js-put-item-stale-version-condition-rejected-item-kept."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-put-item-stale-version-condition-rejected-item-kept"
GROUP = "js-dynamodb-putitem"
SERVICES = ["appsync", "dynamodb"]

# A failed condition makes the function read the stored item to compare it with the write.
ACTIONS = ["dynamodb:PutItem", "dynamodb:GetItem"]

SDL = """
type Doc { id: ID! title: String rev: Int }
type Query { noop: String }
type Mutation { saveRevision(id: ID!, title: String!, basedOn: Int!): Doc }
schema { query: Query mutation: Mutation }
"""

HANDLER = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { id, title, basedOn } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id }),
    attributeValues: util.dynamodb.toMapValues({ title, rev: basedOn + 1 }),
    condition: {
      expression: '#r = :seen',
      expressionNames: { '#r': 'rev' },
      expressionValues: util.dynamodb.toMapValues({ ':seen': basedOn }),
    },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

SAVE = ("mutation($i: ID!, $t: String!, $b: Int!) "
        "{ saveRevision(id: $i, title: $t, basedOn: $b) { id title rev } }")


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
    name = ctx.unique_name("sim2real-xsvc-revs-")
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
    name = ctx.unique_name("sim2real-xsvc-revs-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ACTIONS, "Resource": [table_arn]}]}
    iam.put_role_policy(RoleName=name, PolicyName="table-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="table-access"), "NoSuchEntity"))
    return arn


def _make_api(ctx, appsync) -> tuple[str, str, str]:
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-revs-"), authenticationType="API_KEY",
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


def _stored(ddb, table: str, doc_id: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"id": {"S": doc_id}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutItem whose condition names a stale revision is refused with DynamoDB's conditional-check
    error and leaves the stored item as it was; the same write naming the stored revision lands.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(
        apiId=api_id, name="docs", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="saveRevision", dataSourceName="docs",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=HANDLER)

    seeded = {"id": {"S": "spec"}, "title": {"S": "first draft"}, "rev": {"N": "3"}}
    ddb.put_item(TableName=table, Item=seeded)

    stale = _settled(ctx, url, key, SAVE, {"i": "spec", "t": "overwrite", "b": 1})
    errors = stale.get("errors") or []
    assert len(errors) == 1, f"expected one error for the stale revision, got {stale!r}"
    # The message ends in a per-request id; everything before it is fixed.
    message = errors[0].get("message") or ""
    got = (errors[0].get("errorType"), message.partition(" (Service:")[0])
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"the stale-revision PutItem answered {got!r}")
    assert (stale.get("data") or {}).get("saveRevision") is None, (
        f"the refused PutItem still returned data: {stale!r}")
    assert _stored(ddb, table, "spec") == seeded, (
        f"the refused PutItem changed the stored item to {_stored(ddb, table, 'spec')!r}")

    current = _settled(ctx, url, key, SAVE, {"i": "spec", "t": "second draft", "b": 3})
    assert not current.get("errors"), f"the write naming the stored revision was refused: {current!r}"
    assert current["data"]["saveRevision"] == {"id": "spec", "title": "second draft", "rev": 4}, (
        f"the accepted PutItem returned {current['data']!r}")
    after = {"id": {"S": "spec"}, "title": {"S": "second draft"}, "rev": {"N": "4"}}
    assert _stored(ddb, table, "spec") == after, (
        f"DynamoDB holds {_stored(ddb, table, 'spec')!r} after the accepted write, expected {after!r}")

    again = _settled(ctx, url, key, SAVE, {"i": "spec", "t": "third draft", "b": 3})
    kinds = [e.get("errorType") for e in again.get("errors") or []]
    assert kinds == ["DynamoDB:ConditionalCheckFailedException"], (
        f"replaying the now-stale revision 3 answered {kinds!r}, not a conditional-check failure")
    assert _stored(ddb, table, "spec") == after, (
        f"the replayed stale write changed the item to {_stored(ddb, table, 'spec')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
