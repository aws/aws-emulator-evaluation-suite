"""versioned-data-source-stamps-version-metadata-unversioned-twin-does-not."""

from __future__ import annotations

import datetime
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioned-data-source-stamps-version-metadata-unversioned-twin-does-not"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { noop: String }
type Mutation {
  fileTracked(id: ID!, note: String!): AWSJSON
  filePlain(id: ID!, note: String!): AWSJSON
}
schema { query: Query mutation: Mutation }
"""

# The same put is attached to both data sources; neither resolver asks for conflict detection.
_PUT = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: util.dynamodb.toMapValues({ note: ctx.args.note }),
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_FIELDS = {"fileTracked": "tracked", "filePlain": "plain"}


def _tolerate_gone(undo, *gone):
    """A cleanup calling ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _span(ctx, cap):
    """``cap`` seconds, capped by what the runner has left (less a margin), never under 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _settle(ctx, read, done, what, cap=120.0):
    """Re-read until ``done`` accepts the value; raise naming ``what`` and the last value."""
    stop = time.monotonic() + _span(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(2)


def _gone_table(ctx, ddb, name):
    ddb.delete_table(TableName=name)
    stop = time.monotonic() + _span(ctx, 90.0)
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name} still described after its delete")
        time.sleep(2)


def _gone_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _new_table(ctx, ddb, stem, keys, marker):
    """An on-demand table with string ``keys`` (hash first), ACTIVE, deleted at cleanup."""
    name = ctx.unique_name(stem)
    schema = [{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))]
    arn = ddb.create_table(
        TableName=name, KeySchema=schema, BillingMode="PAY_PER_REQUEST", Tags=marker,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_tolerate_gone(lambda: _gone_table(ctx, ddb, name), "ResourceNotFoundException"))
    _settle(ctx, lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
            lambda s: s == "ACTIVE", f"table {name}")
    return name, arn


def _role_unready(errors):
    """True while AppSync cannot yet act through the data sources' new role."""
    if not errors:
        return False
    kind, text = errors[0].get("errorType", ""), errors[0].get("message", "")
    return (kind == "Unauthorized" and "assume role" in text) or "security token" in text


def _file(ctx, url, api_key, field, item_id, note):
    """Run one put mutation and return its parsed result; refused answers fail the check."""
    query = f"mutation F($i: ID!, $n: String!) {{ {field}(id: $i, note: $n) }}"
    pause, body = 1.0, None
    for _ in range(10):
        reply = requests.post(
            url, json={"query": query, "variables": {"i": item_id, "n": note}},
            headers={"x-api-key": api_key}, verify=ctx.http_verify, timeout=30,
        )
        assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]!r}"
        body = reply.json()
        if not _role_unready(body.get("errors")):
            assert not body.get("errors"), f"{field} was refused: {body!r}"
            return json.loads(body["data"][field])
        left = ctx.time_left()
        if left is not None and left < 30:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the data source role never became usable; last answer {body!r}")


def _delta_rows(ddb, table):
    rows, start = [], {}
    while True:
        page = ddb.scan(TableName=table, ConsistentRead=True, **start)
        rows.extend(page["Items"])
        if "LastEvaluatedKey" not in page:
            return rows
        start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A put through a versioned DynamoDB data source stores _version 1 and _lastChangedAt and logs a
    delta row; the same put through an unversioned data source on that table stores neither.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    base, base_arn = _new_table(ctx, ddb, "sim2real-xsvc-notes-", ["id"], marker)
    delta, delta_arn = _new_table(ctx, ddb, "sim2real-xsvc-notes-log-", ["ds_pk", "ds_sk"], marker)

    role = ctx.unique_name("sim2real-xsvc-notes-writer-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
        Tags=marker,
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_gone(lambda: _gone_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="write-notes",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"],
                           "Resource": [base_arn, delta_arn]}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-notes-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_tolerate_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _settle(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                     lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="tracked", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 60}},
    )
    appsync.create_data_source(
        apiId=api_id, name="plain", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region},
    )
    for field, source in _FIELDS.items():
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName=source,
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_PUT,
        )
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    tracked_id, plain_id = ctx.unique_name("note-t-"), ctx.unique_name("note-p-")
    before_ms = int(time.time() * 1000)
    # The unversioned put goes first, so the versioned row logged after it bounds its absence.
    plain = _file(ctx, url, api_key, "filePlain", plain_id, "left alone")
    tracked = _file(ctx, url, api_key, "fileTracked", tracked_id, "kept in step")
    after_ms = int(time.time() * 1000)

    assert tracked.get("_version") == 1, f"the versioned put answered {tracked!r}, expected _version 1"
    assert set(plain) == {"id", "note"}, f"the unversioned put answered {plain!r}, expected id and note only"

    stored = ddb.get_item(TableName=base, Key={"id": {"S": tracked_id}}, ConsistentRead=True)["Item"]
    assert stored["_version"] == {"N": "1"}, f"the versioned item holds _version {stored.get('_version')!r}"
    changed_ms = int(stored["_lastChangedAt"]["N"])
    # The stamp is the write's own epoch-millisecond time; a minute either way absorbs clock skew.
    assert before_ms - 60_000 <= changed_ms <= after_ms + 60_000, (
        f"_lastChangedAt {changed_ms} is not near the write, made between {before_ms} and {after_ms}"
    )
    assert stored["note"] == {"S": "kept in step"}, f"the versioned item holds {stored!r}"

    raw = ddb.get_item(TableName=base, Key={"id": {"S": plain_id}}, ConsistentRead=True)["Item"]
    assert raw == {"id": {"S": plain_id}, "note": {"S": "left alone"}}, (
        f"the unversioned put stored {raw!r}, expected only id and note"
    )

    logged = _settle(
        ctx, lambda: _delta_rows(ddb, delta),
        lambda rows: any(row.get("id", {}).get("S") == tracked_id for row in rows),
        "the versioned put's delta row", cap=60.0,
    )
    ids = sorted(row.get("id", {}).get("S", "") for row in logged)
    assert ids == [tracked_id], f"the delta table logged ids {ids!r}, expected only the versioned put"
    assert logged[0]["_version"] == {"N": "1"}, f"the delta row holds {logged[0]!r}"
    day = datetime.datetime.fromtimestamp(changed_ms / 1000, tz=datetime.timezone.utc).date()
    assert logged[0]["ds_pk"] == {"S": f"{base}:{day.isoformat()}"}, (
        f"the delta row's ds_pk is {logged[0]['ds_pk']!r}, expected the base table and change date"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
