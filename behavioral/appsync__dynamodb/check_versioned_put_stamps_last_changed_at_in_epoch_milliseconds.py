"""versioned-put-stamps-last-changed-at-in-epoch-milliseconds."""
from __future__ import annotations

import email.utils
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioned-put-stamps-last-changed-at-in-epoch-milliseconds"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query mutation: Mutation }
type Memo { id: ID! text: String _version: Int _lastChangedAt: AWSTimestamp }
type Query { noop: String }
type Mutation { saveMemo(id: ID!, text: String!, expectedVersion: Int): Memo }
"""

RESOLVER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const { id, text, expectedVersion } = ctx.args;
  const key = util.dynamodb.toMapValues({ id });
  if (expectedVersion) {
    return {
      operation: 'UpdateItem',
      key,
      update: {
        expression: 'SET #t = :t',
        expressionNames: { '#t': 'text' },
        expressionValues: util.dynamodb.toMapValues({ ':t': text }),
      },
      _version: expectedVersion,
    };
  }
  return { operation: 'PutItem', key, attributeValues: util.dynamodb.toMapValues({ text }) };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

SAVE = ("mutation S($id: ID!, $t: String!, $v: Int) "
        "{ saveMemo(id: $id, text: $t, expectedVersion: $v) { id text _version _lastChangedAt } }")

# Slack between a change stamp and the HTTP Date of the answer carrying it: the Date has whole
# seconds and may come from another host's clock.
SLACK_MS = 10_000

PROPAGATING = (
    "Unable to assume role",
    "The security token included in the request is invalid",
    "is not authorized to perform",
)


def _undo(fn, *gone):
    """A cleanup that raises on a failed delete unless the code says it is already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx, cap_s):
    """Seconds a wait may take: ``cap_s`` bounded by what the runner leaves, never below 5."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _until(ctx, read, done, what, cap_s=120.0):
    """Read every 2 s until ``done(value)``; raise with the last value when the wait runs out."""
    end = time.monotonic() + _budget(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(2)


def _save(ctx, url, key, memo_id, text, version=None):
    """POST the mutation; return (status, body, the answer's Date in epoch milliseconds)."""
    resp = requests.post(url, json={"query": SAVE,
                                    "variables": {"id": memo_id, "t": text, "v": version}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    date = resp.headers.get("Date")
    assert date, f"the GraphQL answer carried no Date header: {dict(resp.headers)!r}"
    date_ms = int(email.utils.parsedate_to_datetime(date).timestamp() * 1000)
    return resp.status_code, (resp.json() if resp.content else {}), date_ms


def _settling(body):
    return any(any(m in (e.get("message") or "") for m in PROPAGATING)
               for e in body.get("errors") or [])


def _table(ctx, ddb, name, keys):
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=[{"Key": "sim2real", "Value": CHECK}],
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A put through a versioned data source stores _lastChangedAt as a number in epoch milliseconds
    of the write, returns the same value, and a versioned update raises it with _version.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/tutorial-delta-sync.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    base = ctx.unique_name("sim2real-xsvc-memo-")
    delta = ctx.unique_name("sim2real-xsvc-memolog-")
    base_arn = _table(ctx, ddb, base, ["id"])
    delta_arn = _table(ctx, ddb, delta, ["ds_pk", "ds_sk"])

    role = ctx.unique_name("sim2real-xsvc-memo-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="versioned", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                       "dynamodb:DeleteItem", "dynamodb:Query"],
            "Resource": [base_arn, delta_arn]}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-memo-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(
        apiId=api_id, name="Memos", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 30}})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="saveMemo",
                            dataSourceName="Memos", code=RESOLVER,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
                            syncConfig={"conflictDetection": "VERSION",
                                        "conflictHandler": "OPTIMISTIC_CONCURRENCY"})
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The role reaches AppSync only after IAM propagates; each attempt writes a fresh memo id.
    deadline = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        memo = f"memo-{attempt}"
        status, body, date_ms = _save(ctx, url, key, memo, "draft")
        if not _settling(body) or time.monotonic() > deadline:
            break
        time.sleep(min(2.0 ** attempt, 8.0))
    assert status == 200 and not body.get("errors"), f"the first put failed: {status} {body!r}"
    first = body["data"]["saveMemo"]
    stamp = first["_lastChangedAt"]
    assert (first["id"], first["text"], first["_version"]) == (memo, "draft", 1), (
        f"the first put returned {first!r}, expected {memo!r} with text 'draft' at _version 1")
    assert isinstance(stamp, int) and abs(stamp - date_ms) <= SLACK_MS, (
        f"_lastChangedAt {stamp!r} is not the write time in epoch milliseconds "
        f"(the answer's Date was {date_ms} ms)")

    stored = ddb.get_item(TableName=base, Key={"id": {"S": memo}}, ConsistentRead=True)["Item"]
    assert (stored["_lastChangedAt"], stored["_version"], stored["text"]) == (
        {"N": str(stamp)}, {"N": "1"}, {"S": "draft"}), (
        f"the base table holds {stored!r}, expected _lastChangedAt {stamp} at _version 1")

    status, body, date_ms = _save(ctx, url, key, memo, "final", 1)
    assert status == 200 and not body.get("errors"), f"the versioned update failed: {status} {body!r}"
    second = body["data"]["saveMemo"]
    restamp = second["_lastChangedAt"]
    assert (second["text"], second["_version"]) == ("final", 2), (
        f"the update at _version 1 returned {second!r}, expected text 'final' at _version 2")
    assert isinstance(restamp, int) and restamp > stamp and abs(restamp - date_ms) <= SLACK_MS, (
        f"the second _lastChangedAt {restamp!r} must exceed the first {stamp} and match the "
        f"answer's Date {date_ms} ms")

    stored = ddb.get_item(TableName=base, Key={"id": {"S": memo}}, ConsistentRead=True)["Item"]
    assert (stored["_lastChangedAt"], stored["_version"], stored["text"]) == (
        {"N": str(restamp)}, {"N": "2"}, {"S": "final"}), (
        f"after the update the base table holds {stored!r}, expected _lastChangedAt "
        f"{restamp} at _version 2")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
