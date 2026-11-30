"""versioned-put-metadata-pushes-item-over-size-limit-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioned-put-metadata-pushes-item-over-size-limit-rejected"
GROUP = "versioned-data-source"
SERVICES = ["appsync", "dynamodb"]

# DynamoDB's item size limit: attribute name bytes plus value bytes.
ITEM_LIMIT = 400 * 1024
# Below the limit by less than _version and _lastChangedAt take, so only the metadata overflows it.
SLACK = 16
# The guide's advice is to reserve 500 bytes plus the key size; this leaves 600 and the key.
RESERVE = 600

SCHEMA = """
schema { query: Query mutation: Mutation }
type Crate { id: ID! _version: Int _lastChangedAt: AWSTimestamp }
type Query { noop: String }
type Mutation { pack(id: ID!, fill: Int!): Crate }
"""

# A versioned put of one string attribute holding `fill` characters, built inside the resolver.
CODE = """
import { util } from '@aws-appsync/utils';
import { put } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  let cargo = 'q';
  // Nineteen doublings reach 2^19 characters, more than any item can hold.
  for (const step of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]) {
    cargo = cargo.concat(cargo);
  }
  return put({ key: { id: ctx.args.id }, item: { cargo: cargo.slice(0, ctx.args.fill) } });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

PACK = "mutation P($id: ID!, $n: Int!) { pack(id: $id, fill: $n) { id _version _lastChangedAt } }"


def _undo(fn, *gone_codes):
    """A cleanup that tolerates only the resource's own not-found codes and raises on anything else."""

    def cleanup():
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _budget(ctx, cap):
    """Seconds a wait may take: ``cap``, never past the check's remaining time, never under 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _poll(ctx, read, done, what, cap=120.0):
    """Read every 2 s until ``done(read())`` holds; raise naming the last read when time runs out."""
    end = time.monotonic() + _budget(ctx, cap)
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not happen in time; last read {seen!r}")
        time.sleep(2)


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, url, key, document, variables):
    """POST one GraphQL document with the API key; the decoded body."""
    payload = json.dumps({"query": document, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return {"status": err.code, **json.loads(err.read() or b"{}")}


def _role_pending(answer):
    """True while AppSync cannot yet use the data source role created moments ago."""
    text = json.dumps(answer.get("errors") or [])
    return "assume" in text.lower() or "not authorized to perform" in text


def _send_once_role_ready(ctx, url, key, document, variables):
    """The first data-plane call, resent with backoff only while the new role propagates."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    answer = {}
    for attempt in range(10):
        answer = _send(ctx, url, key, document, variables)
        if not _role_pending(answer) or time.monotonic() > deadline:
            return answer
        time.sleep(min(2 * 2 ** attempt, 15))
    return answer


def _new_table(ctx, ddb, name, keys):
    """An on-demand table keyed on the string attributes ``keys`` (hash, then range)."""
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _stored(ddb, table, item_id):
    return ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True).get("Item")


def _delta_ids(ddb, table):
    """The base-table ids every delta sync entry in ``table`` records."""
    ids, page = set(), {}
    while True:
        out = ddb.scan(TableName=table, ConsistentRead=True, **page)
        ids.update(row["id"]["S"] for row in out["Items"] if "id" in row)
        if "LastEvaluatedKey" not in out:
            return ids
        page = {"ExclusiveStartKey": out["LastEvaluatedKey"]}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An item that fits DynamoDB's 400 KB limit when written directly is refused as oversized
    through a versioned data source, whose _version and _lastChangedAt fields add to its size.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")

    base = ctx.unique_name("sim2real-xsvc-crates-")
    delta = ctx.unique_name("sim2real-xsvc-cratelog-")
    base_arn = _new_table(ctx, ddb, base, ["id"])
    delta_arn = _new_table(ctx, ddb, delta, ["ds_pk", "ds_sk"])

    role = ctx.unique_name("sim2real-xsvc-crates-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="versioned-crates", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                                  "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
                       "Resource": [base_arn, delta_arn]}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="versioned-crates"),
                         "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-crates-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"the schema did not become active: {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="crates", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 0, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 30}},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="crates"),
                         "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="pack", dataSourceName="crates",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=CODE,
        syncConfig={"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation",
                                                         fieldName="pack"), "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Three ids of one length, so a given fill gives each the same item size.
    stem = ctx.unique_name("crate-")
    direct_id, roomy_id, tight_id = f"{stem}-d", f"{stem}-r", f"{stem}-t"
    tight_fill = ITEM_LIMIT - SLACK - (len("id") + len(direct_id) + len("cargo"))

    ddb.put_item(TableName=base, Item={"id": {"S": direct_id}, "cargo": {"S": "q" * tight_fill}})
    written = _stored(ddb, base, direct_id)
    assert written is not None and len(written["cargo"]["S"]) == tight_fill, (
        f"a direct write {SLACK} bytes under the limit was not stored whole: "
        f"{None if written is None else len(written['cargo']['S'])!r} characters"
    )

    roomy = _send_once_role_ready(ctx, url, key, PACK, {"id": roomy_id, "n": tight_fill - RESERVE})
    assert not roomy.get("errors"), f"a versioned put with {RESERVE} bytes to spare answered {roomy!r}"
    assert roomy["data"]["pack"]["_version"] == 1, f"a first versioned put answered {roomy['data']!r}"
    raw = _stored(ddb, base, roomy_id) or {}
    got = (raw.get("_version", {}).get("N"), "_lastChangedAt" in raw, len(raw.get("cargo", {}).get("S", "")))
    assert got == ("1", True, tight_fill - RESERVE), (
        f"the stored item has (_version, _lastChangedAt present, cargo length) {got!r}"
    )

    tight = _send(ctx, url, key, PACK, {"id": tight_id, "n": tight_fill})
    errors = tight.get("errors") or []
    assert len(errors) == 1 and (tight.get("data") or {}).get("pack") is None, (
        f"a versioned put of the item that fit directly was not refused once: {tight!r}"
    )
    reason, _, origin = errors[0].get("message", "").partition(" (Service: ")
    got = (errors[0].get("errorType"), reason, origin.partition(", Request ID: ")[0])
    assert got == ("DynamoDB:DynamoDbException", "Item size has exceeded the maximum allowed size",
                   "DynamoDb, Status Code: 400"), f"the oversized versioned put answered {got!r}"
    assert _stored(ddb, base, tight_id) is None, "the refused versioned put still stored its item"

    logged = _poll(ctx, lambda: _delta_ids(ddb, delta), lambda ids: roomy_id in ids,
                   "a delta sync entry for the stored put", cap=60.0)
    assert roomy_id in logged and tight_id not in logged, (
        f"the delta table records the stored put: {roomy_id in logged!r}, "
        f"the refused put: {tight_id in logged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
