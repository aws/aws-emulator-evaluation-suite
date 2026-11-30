"""appsync-versioned-delete-tombstone-ttl-follows-base-table-ttl-and-zero-removes-item."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-versioned-delete-tombstone-ttl-follows-base-table-ttl-and-zero-removes-item"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

LABEL = [{"Key": "sim2real", "Value": CHECK}]
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
RETAIN_MIN = 7
DELTA_MIN = 11

SDL = """
type Card {
  id: ID!
  label: String
  _version: Int
  _deleted: Boolean
}
type Query {
  noop: String
}
type Mutation {
  putKept(id: ID!, label: String!): Card
  dropKept(id: ID!, v: Int!): Card
  putPurged(id: ID!, label: String!): Card
  dropPurged(id: ID!, v: Int!): Card
}
schema { query: Query mutation: Mutation }
"""

PUT_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'PutItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           attributeValues: util.dynamodb.toMapValues({ label: ctx.args.label }) };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

DROP_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'DeleteItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           _version: ctx.args.v };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

SYNC = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}


def _gone(undo, *missing):
    """A teardown that tolerates only the resource's own not-found codes."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _until(ctx, probe, done, what, cap_s=180.0):
    """Re-read ``probe`` every 2 s until ``done`` holds; raise naming the last read otherwise."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {last!r}")
        time.sleep(2)


def _table(ctx, ddb, prefix, keys):
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=LABEL,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))],
    )

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_gone(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _role(ctx, iam, arns):
    name = ctx.unique_name("sim2real-xsvc-cards-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                   "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
        "Resource": arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="cards", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="cards"),
                         "NoSuchEntity"))
    return arn


def _api_alive(appsync, api_id) -> bool:
    try:
        appsync.get_graphql_api(apiId=api_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return False
        raise
    return True


def _api(ctx, appsync):
    made = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-cards-api-"),
                                      authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = made["graphqlApi"]["apiId"]

    def drop() -> None:
        appsync.delete_graphql_api(apiId=api_id)
        _until(ctx, lambda: _api_alive(appsync, api_id), lambda a: not a, "API deletion", 60.0)

    ctx.on_cleanup(_gone(drop, "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended in {state!r}, expected 'SUCCESS'"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    return api_id, made["graphqlApi"]["uris"]["GRAPHQL"], key


def _past_role_propagation(ctx, send):
    """``send()`` again while AppSync cannot yet assume the new data source role, at most 10 times."""
    pause = 1.0
    for _ in range(10):
        out = send()
        if not any(e.get("errorType") == "Unauthorized"
                   and str(e.get("message", "")).startswith("Unable to assume role")
                   for e in out.get("errors") or []):
            return out
        left = ctx.time_left()
        if left is not None and left < 40:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"AppSync still could not assume the data source role: {out!r}")


def _tls(verify):
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _mutate(ctx, url, key, field, args):
    """Run Mutation ``field`` with ``args``; ``(errors, data)`` of the answer."""
    types = {"id": "ID!", "label": "String!", "v": "Int!"}
    decl = ", ".join(f"${k}: {types[k]}" for k in args)
    call = ", ".join(f"{k}: ${k}" for k in args)
    query = f"mutation M({decl}) {{ {field}({call}) {{ id label _version _deleted }} }}"
    req = urllib.request.Request(url, method="POST",
                                 data=json.dumps({"query": query, "variables": args}).encode(),
                                 headers={"Content-Type": "application/json", "x-api-key": key})

    def send():
        try:
            with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise AssertionError(f"GraphQL POST answered HTTP {exc.code}: {exc.read()[:300]!r}")

    out = _past_role_propagation(ctx, send)
    return out.get("errors"), (out.get("data") or {}).get(field)


def _delta_rows(ddb, delta, card_id):
    rows = ddb.scan(TableName=delta, ConsistentRead=True)["Items"]
    return [r for r in rows if r.get("id", {}).get("S") == card_id]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A versioned delete leaves a _deleted tombstone whose _ttl, in epoch seconds, is its change
    time plus BaseTableTTL minutes; with BaseTableTTL 0 the item leaves the base table at once.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    kept, kept_arn = _table(ctx, ddb, "sim2real-xsvc-cards-kept-", ["id"])
    purged, purged_arn = _table(ctx, ddb, "sim2real-xsvc-cards-purged-", ["id"])
    delta, delta_arn = _table(ctx, ddb, "sim2real-xsvc-cards-delta-", ["ds_pk", "ds_sk"])
    role_arn = _role(ctx, iam, [a for t in (kept_arn, purged_arn, delta_arn)
                                for a in (t, f"{t}/*")])
    api_id, published, key = _api(ctx, appsync)

    for suffix, table, retain in (("Kept", kept, RETAIN_MIN), ("Purged", purged, 0)):
        source = ctx.unique_name(f"cards{suffix}_").replace("-", "_")
        appsync.create_data_source(
            apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
            dynamodbConfig={"tableName": table, "awsRegion": ctx.region, "versioned": True,
                            "deltaSyncConfig": {"baseTableTTL": retain,
                                                "deltaSyncTableName": delta,
                                                "deltaSyncTableTTL": DELTA_MIN}})
        for field, code in ((f"put{suffix}", PUT_CODE), (f"drop{suffix}", DROP_CODE)):
            appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                    dataSourceName=source, runtime=JS, code=code, syncConfig=SYNC)
    url = ctx.endpoint_url(published)

    for suffix in ("Kept", "Purged"):
        card = f"card-{suffix.lower()}"
        errors, got = _mutate(ctx, url, key, f"put{suffix}", {"id": card, "label": "alpha"})
        assert errors is None and got == {"id": card, "label": "alpha", "_version": 1,
                                          "_deleted": None}, (
            f"put{suffix} gave data={got!r} errors={errors!r}, expected the item at _version 1"
        )
        errors, got = _mutate(ctx, url, key, f"drop{suffix}", {"id": card, "v": 1})
        assert errors is None and got is not None and got["id"] == card, (
            f"drop{suffix} at _version 1 gave data={got!r} errors={errors!r}"
        )

    tomb = ddb.get_item(TableName=kept, Key={"id": {"S": "card-kept"}},
                        ConsistentRead=True).get("Item")
    assert tomb is not None, "the delete with BaseTableTTL 7 removed the item instead of keeping it"
    assert tomb.get("_deleted") == {"BOOL": True} and tomb.get("_version") == {"N": "2"}, (
        f"the tombstone is {tomb!r}, expected _deleted true at _version 2"
    )
    changed_s = int(tomb["_lastChangedAt"]["N"]) // 1000
    assert int(tomb["_ttl"]["N"]) == changed_s + RETAIN_MIN * 60, (
        f"tombstone _ttl {tomb['_ttl']!r} with _lastChangedAt {tomb['_lastChangedAt']!r}, expected "
        f"the change time in epoch seconds plus {RETAIN_MIN} minutes"
    )
    now_s = time.time()
    assert abs(changed_s - now_s) < 600, (
        f"the tombstone's change time {changed_s} is not an epoch-milliseconds time near now {now_s:.0f}"
    )

    gone = ddb.get_item(TableName=purged, Key={"id": {"S": "card-purged"}}, ConsistentRead=True)
    assert "Item" not in gone, f"with BaseTableTTL 0 the deleted item is still stored: {gone['Item']!r}"

    rows = _until(ctx, lambda: _delta_rows(ddb, delta, "card-purged"),
                  lambda r: {x.get("_version", {}).get("N") for x in r} >= {"1", "2"},
                  "delta records of the purged item's put and delete")
    removal = [r for r in rows if r["_version"] == {"N": "2"}]
    assert len(removal) == 1 and removal[0].get("_deleted") == {"BOOL": True}, (
        f"the delta table holds {removal!r} for the delete, expected one _deleted record at version 2"
    )
    logged_s = int(removal[0]["_lastChangedAt"]["N"]) // 1000
    assert int(removal[0]["_ttl"]["N"]) == logged_s + DELTA_MIN * 60, (
        f"delta _ttl {removal[0]['_ttl']!r}, expected its change time plus {DELTA_MIN} minutes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
