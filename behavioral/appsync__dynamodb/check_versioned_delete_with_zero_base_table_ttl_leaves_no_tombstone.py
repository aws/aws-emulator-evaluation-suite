"""versioned-delete-with-zero-base-table-ttl-leaves-no-tombstone."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioned-delete-with-zero-base-table-ttl-leaves-no-tombstone"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
schema { query: Query mutation: Mutation }
type Memo { id: ID! text: String _version: Int _deleted: Boolean _lastChangedAt: AWSTimestamp }
type Query { memo(id: ID!): Memo }
type Mutation {
  writeMemo(id: ID!, text: String!): Memo
  dropImmediately(id: ID!, version: Int!): Memo
  dropWithTombstone(id: ID!, version: Int!): Memo
}
"""

_WRITE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: util.dynamodb.toMapValues({ text: ctx.args.text }),
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_DROP = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'DeleteItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    _version: ctx.args.version,
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_WRITE_DOC = "mutation W($id: ID!, $text: String!) { writeMemo(id: $id, text: $text) { id text _version } }"
_DROP_DOC = (
    "mutation D($id: ID!, $version: Int!) { %s(id: $id, version: $version) "
    "{ id _version _deleted _lastChangedAt } }"
)
_CONFLICT = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}
_TOMBSTONE_MINUTES = 30


def _quiet(undo, *gone_codes):
    """Run ``undo``; a ClientError other than the resource's own not-found codes propagates."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _until(ctx, read, ok, label, ceiling_s=150.0):
    """Repeat ``read()`` every 2 s until ``ok`` accepts it, bounded by the check's time left."""
    remaining = ctx.time_left()
    limit_s = ceiling_s if remaining is None else max(2.0, min(ceiling_s, remaining - 10.0))
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} not reached in {limit_s:.0f}s; last value {value!r}")
        time.sleep(2)


def _context(ctx):
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _graphql(ctx, url, key, document, variables):
    """POST one GraphQL operation with the API key; return the HTTP status and the JSON body."""
    payload = json.dumps({"query": document, "variables": variables}).encode()
    request = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_context(ctx)) as reply:
            return reply.status, json.loads(reply.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _role_not_ready(answer):
    """True while the data source role cannot yet be assumed or its inline policy is not in force."""
    for err in answer[1].get("errors") or []:
        text = str(err.get("message", ""))
        if text.startswith("Unable to assume role") or "is not authorized to perform" in text:
            return True
    return False


def _create_table(ctx, ddb, name, keys):
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_quiet(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A delete through a versioned data source whose baseTableTTL is 0 removes the item from the
    base table at once; the same delete through a baseTableTTL > 0 source keeps a _deleted tombstone.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    role = ctx.unique_name("sim2real-xsvc-memo-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    memos = ctx.unique_name("sim2real-xsvc-memos-")
    journal = ctx.unique_name("sim2real-xsvc-memojournal-")
    memos_arn = _create_table(ctx, ddb, memos, ("id",))
    journal_arn = _create_table(ctx, ddb, journal, ("ds_pk", "ds_sk"))

    iam.put_role_policy(RoleName=role, PolicyName="memo-tables", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                                  "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
                       "Resource": [memos_arn, journal_arn]}]}))
    ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=role, PolicyName="memo-tables"),
                          "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-memo-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_quiet(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    built = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"

    for source, base_ttl in (("Immediate", 0), ("Tombstoned", _TOMBSTONE_MINUTES)):
        appsync.create_data_source(
            apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
            dynamodbConfig={"tableName": memos, "awsRegion": ctx.region, "versioned": True,
                            "deltaSyncConfig": {"baseTableTTL": base_ttl,
                                                "deltaSyncTableName": journal,
                                                "deltaSyncTableTTL": 30}},
        )
    stored = appsync.get_data_source(apiId=api_id, name="Immediate")["dataSource"]
    assert stored["dynamodbConfig"]["deltaSyncConfig"]["baseTableTTL"] == 0, (
        f"the zero-TTL data source reads back as {stored['dynamodbConfig']!r}"
    )
    for field, source, code in (("writeMemo", "Tombstoned", _WRITE),
                                ("dropImmediately", "Immediate", _DROP),
                                ("dropWithTombstone", "Tombstoned", _DROP)):
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName=source,
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code,
            syncConfig=_CONFLICT,
        )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    for memo_id in ("memo-a", "memo-b"):
        status, body = _until(
            ctx, lambda m=memo_id: _graphql(ctx, url, api_key, _WRITE_DOC, {"id": m, "text": m}),
            lambda r: not _role_not_ready(r), "the data source role taking effect")
        assert status == 200 and not body.get("errors"), f"writing {memo_id} answered {status}: {body!r}"
        assert body["data"]["writeMemo"]["_version"] == 1, f"first write of {memo_id}: {body!r}"

    replies = {}
    for memo_id, field in (("memo-a", "dropImmediately"), ("memo-b", "dropWithTombstone")):
        status, body = _until(
            ctx, lambda m=memo_id, f=field: _graphql(ctx, url, api_key, _DROP_DOC % f,
                                                     {"id": m, "version": 1}),
            lambda r: not _role_not_ready(r), "the data source role taking effect")
        assert status == 200 and not body.get("errors"), f"{field} answered {status}: {body!r}"
        replies[memo_id] = body["data"][field]

    gone = ddb.get_item(TableName=memos, Key={"id": {"S": "memo-a"}}, ConsistentRead=True)
    assert "Item" not in gone, (
        f"after a delete with baseTableTTL 0 the base table still holds the item: {gone['Item']!r}"
    )

    kept = ddb.get_item(TableName=memos, Key={"id": {"S": "memo-b"}}, ConsistentRead=True)
    assert "Item" in kept, "after a delete with baseTableTTL > 0 the base table holds no tombstone"
    tomb = kept["Item"]
    changed_ms = replies["memo-b"]["_lastChangedAt"]
    got = (tomb.get("_deleted"), tomb.get("_version"), tomb.get("_ttl"))
    want = ({"BOOL": True}, {"N": "2"},
            {"N": str(changed_ms // 1000 + _TOMBSTONE_MINUTES * 60)})
    assert got == want, f"the tombstone's (_deleted, _version, _ttl) is {got!r}, want {want!r}"
    assert tomb.get("text") == {"S": "memo-b"}, f"the tombstone dropped the item's text: {tomb!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
