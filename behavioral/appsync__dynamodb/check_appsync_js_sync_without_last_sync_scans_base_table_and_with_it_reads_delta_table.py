"""appsync-js-sync-without-last-sync-scans-base-table-and-with-it-reads-delta-table."""
from __future__ import annotations

import json
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-sync-without-last-sync-scans-base-table-and-with-it-reads-delta-table"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Note { id: ID! title: String _version: Int _lastChangedAt: AWSTimestamp }
type NotePage { items: [Note] nextToken: String startedAt: AWSTimestamp }
type Query { syncNotes(lastSync: AWSTimestamp): NotePage }
type Mutation { addNote(id: ID!, title: String!): Note }
schema { query: Query mutation: Mutation }
"""

# lastSync is left out of the request object entirely when the caller sends none.
SYNC_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const req = { operation: 'Sync', limit: 100 };
  if (ctx.args.lastSync !== undefined && ctx.args.lastSync !== null) {
    req.lastSync = ctx.args.lastSync;
  }
  return req;
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

ADD_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: util.dynamodb.toMapValues({ title: ctx.args.title }),
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
VERSIONED = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}
SYNC_DOC = "query S($t: AWSTimestamp) { syncNotes(lastSync: $t) { items { id title _version } nextToken startedAt } }"
ADD_DOC = "mutation A($id: ID!, $t: String!) { addNote(id: $id, title: $t) { id _version } }"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 45.0))


def _schema_built(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it succeeds; a failed or stuck build fails the check."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"the schema did not build: {state!r}"
        assert time.monotonic() < deadline, f"the schema build stayed at {state['status']!r}"
        time.sleep(2)


def _new_table(ddb, name: str, keys: list[tuple[str, str]]) -> str:
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k, _ in keys],
        KeySchema=[{"AttributeName": k, "KeyType": kind} for k, kind in keys],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


class _Gql:
    """POSTs GraphQL documents to the API's published endpoint with its API key."""

    def __init__(self, ctx, uri: str, key: str):
        self.url = ctx.endpoint_url(uri)
        self.key = key
        self.tls = _ssl_context(ctx.http_verify)

    def __call__(self, doc: str, variables: dict) -> dict:
        req = urllib.request.Request(
            self.url,
            data=json.dumps({"query": doc, "variables": variables}).encode(),
            headers={"content-type": "application/json", "x-api-key": self.key},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30, context=self.tls) as resp:
            status, body = resp.status, resp.read()
        assert status == 200, f"GraphQL answered HTTP {status}: {body[:300]!r}"
        return json.loads(body)


def _data(reply: dict, field: str):
    assert not reply.get("errors"), f"{field} reported errors: {reply.get('errors')!r}"
    return reply["data"][field]


def _first_sync(ctx, gql) -> dict:
    """The first full Sync, retried while AppSync is still refused the just-created role."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    pause = 2.0
    for _ in range(10):
        reply = gql(SYNC_DOC, {"t": None})
        kinds = {e.get("errorType") for e in reply.get("errors") or []}
        if not ({"Unauthorized", "DynamoDB:AccessDeniedException"} & kinds) or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return _data(reply, "syncNotes")


def _sync_ids(gql, last_sync) -> tuple[set, int]:
    page = _data(gql(SYNC_DOC, {"t": last_sync}), "syncNotes")
    assert page["nextToken"] is None, f"a few notes must fit in one Sync page: {page!r}"
    assert isinstance(page["startedAt"], int) and page["startedAt"] > 0, (
        f"Sync returned no startedAt cursor: {page!r}"
    )
    return {item["id"] for item in page["items"]}, page["startedAt"]


def _settle(ctx, read, want: set, what: str) -> set:
    """Re-read until ``read()`` equals ``want`` on two reads in a row; raise naming the last one."""
    deadline = time.monotonic() + _cap(ctx, 90.0)
    hits, seen = 0, None
    while True:
        seen = read()
        hits = hits + 1 if seen == want else 0
        if hits >= 2:
            return seen
        assert time.monotonic() < deadline, f"{what}: expected ids {sorted(want)!r}, last read {sorted(seen)!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Sync with no lastSync scans the base table, so a row written there directly is returned and a
    row deleted there directly is not; with lastSync it reads the delta table, which shows the reverse.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-sync.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-conflict-detection-and-sync-sync-operations.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    base = ctx.unique_name("sim2real-xsvc-syncbase-")
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, base), "ResourceNotFoundException"))
    base_arn = _new_table(ddb, base, [("id", "HASH")])
    delta = ctx.unique_name("sim2real-xsvc-syncdelta-")
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, delta), "ResourceNotFoundException"))
    delta_arn = _new_table(ddb, delta, [("ds_pk", "HASH"), ("ds_sk", "RANGE")])

    role = ctx.unique_name("sim2real-xsvc-sync-")[:64]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role,
        PolicyName="versioned-notes",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                           "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
                "Resource": [base_arn, delta_arn],
            }],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-sync-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    _schema_built(ctx, appsync, api_id)

    source = "notes_" + ctx.unique_name("v").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={
            "tableName": base, "awsRegion": ctx.region, "versioned": True,
            "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta, "deltaSyncTableTTL": 30},
        },
    )
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))
    for type_name, field, code in (("Query", "syncNotes", SYNC_CODE), ("Mutation", "addNote", ADD_CODE)):
        appsync.create_resolver(apiId=api_id, typeName=type_name, fieldName=field, dataSourceName=source,
                                runtime=JS, code=code, syncConfig=VERSIONED)
        ctx.on_cleanup(_teardown(
            lambda t=type_name, f=field: appsync.delete_resolver(apiId=api_id, typeName=t, fieldName=f),
            "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real sync notes")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    assert "GRAPHQL" in (api.get("uris") or {}), f"the API published no GRAPHQL address: {api.get('uris')!r}"
    gql = _Gql(ctx, api["uris"]["GRAPHQL"], key)

    empty = _first_sync(ctx, gql)
    assert empty["items"] == [] and isinstance(empty["startedAt"], int), (
        f"a Sync of the new empty table answered {empty!r}"
    )
    first_cursor = empty["startedAt"]
    through_api = ctx.unique_name("api-")
    written = _data(gql(ADD_DOC, {"id": through_api, "t": "through-api"}), "addNote")
    assert written == {"id": through_api, "_version": 1}, f"the versioned PutItem answered {written!r}"
    erased = ctx.unique_name("erased-")
    assert _data(gql(ADD_DOC, {"id": erased, "t": "through-api"}), "addNote")["_version"] == 1, (
        "the second versioned PutItem did not start at version 1"
    )
    _, cursor = _sync_ids(gql, None)
    later = ctx.unique_name("later-")
    assert _data(gql(ADD_DOC, {"id": later, "t": "after-cursor"}), "addNote")["_version"] == 1, (
        "the PutItem after the cursor did not start at version 1"
    )

    direct = ctx.unique_name("direct-")
    ddb.put_item(TableName=base, Item={
        "id": {"S": direct}, "title": {"S": "base-only"}, "_version": {"N": "1"},
        "_lastChangedAt": {"N": str(int(time.time() * 1000))},
    })
    ddb.delete_item(TableName=base, Key={"id": {"S": erased}})
    assert "Item" not in ddb.get_item(TableName=base, Key={"id": {"S": erased}}, ConsistentRead=True), (
        "the direct DeleteItem left the erased row in the base table"
    )

    # Each read must match exactly: the base scan holds the direct row and not the erased one, and
    # the delta reads hold the API writes after their cursor and never the direct row.
    _settle(ctx, lambda: _sync_ids(gql, None)[0], {through_api, later, direct}, "a Sync without lastSync")
    _settle(ctx, lambda: _sync_ids(gql, cursor)[0], {later}, "a Sync from the cursor after two API writes")
    _settle(ctx, lambda: _sync_ids(gql, first_cursor)[0], {through_api, erased, later},
            "a Sync from the cursor taken before every API write")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
