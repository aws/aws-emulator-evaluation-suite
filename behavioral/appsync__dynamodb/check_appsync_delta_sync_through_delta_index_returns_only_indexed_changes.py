"""appsync-delta-sync-through-delta-index-returns-only-indexed-changes."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-delta-sync-through-delta-index-returns-only-indexed-changes"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Seat {
  owner: String!
  seat: String!
  label: String
  _version: Int
  _deleted: Boolean
  _lastChangedAt: AWSTimestamp
}
type SeatPage {
  items: [Seat]
  nextToken: String
  startedAt: AWSTimestamp
}
type Query { seats(lastSync: AWSTimestamp): SeatPage }
type Mutation {
  book(owner: String!, seat: String!, label: String!): Seat
  bookUnindexed(owner: String!, seat: String!, label: String!): Seat
}
schema { query: Query mutation: Mutation }
"""

INDEX = "deltaByDay"

BOOK_REQUEST = """{
  "version": "2018-05-29",
  "operation": "PutItem",
  "customPartitionKey": "owner",
  "populateIndexFields": %(indexed)s,
  "key": {
    "owner": $util.dynamodb.toDynamoDBJson($ctx.args.owner),
    "seat": $util.dynamodb.toDynamoDBJson($ctx.args.seat)
  },
  "attributeValues": { "label": $util.dynamodb.toDynamoDBJson($ctx.args.label) },
  "_version": 1
}"""

SEATS_REQUEST = """{
  "version": "2018-05-29",
  "operation": "Sync",
  "deltaIndexName": "%(index)s",
  "limit": 100,
  "lastSync": $util.toJson($util.defaultIfNull($ctx.args.lastSync, null))
}"""

PASS_THROUGH = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

BOOK = ("mutation B($o: String!, $s: String!, $l: String!) "
        "{ %s(owner: $o, seat: $s, label: $l) { owner seat label _version } }")
SEATS = ("query S($since: AWSTimestamp) "
         "{ seats(lastSync: $since) { items { owner seat label _version _lastChangedAt } "
         "nextToken startedAt } }")
VERSIONING = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}


def _drop(undo, *gone):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _wait(ctx, read, ok, what, cap_s=120.0):
    """Read every 2 s until ``ok`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    end = time.monotonic() + budget
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {seen!r}")
        time.sleep(2)


def _tls(verify):
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _graphql(ctx, url, key, document, variables):
    """POST one GraphQL document with the API key; the decoded body, whatever the status."""
    body = json.dumps({"query": document, "variables": variables}).encode()
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raise AssertionError(f"GraphQL POST answered HTTP {exc.code}: {exc.read()[:300]!r}")


def _role_not_ready(answer):
    """True while AppSync cannot yet use the new service role, so nothing reached the table."""
    errors = answer.get("errors") or []
    if len(errors) != 1:
        return False
    kind = errors[0].get("errorType") or ""
    text = errors[0].get("message") or ""
    return (kind == "Unauthorized" and "assume role" in text) or (
        kind.startswith("DynamoDB:") and ("AccessDenied" in kind or "security token" in text)
    )


def _send(ctx, url, key, document, variables):
    """Send, again only while the service role is propagating: at most 10 tries, backing off."""
    pause = 1.0
    for _ in range(10):
        answer = _graphql(ctx, url, key, document, variables)
        left = ctx.time_left()
        if not _role_not_ready(answer) or (left is not None and left < 40):
            return answer
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return answer




def _table(ctx, ddb, label, hash_key, range_key, index=None):
    """An on-demand table keyed by two strings, optionally with a GSI on the delta index keys."""
    name = ctx.unique_name("sim2real-xsvc-seats-")
    names = [hash_key, range_key] + (["gsi_ds_pk", "gsi_ds_sk"] if index else [])
    extra = {}
    if index:
        extra["GlobalSecondaryIndexes"] = [{
            "IndexName": index, "Projection": {"ProjectionType": "ALL"},
            "KeySchema": [{"AttributeName": "gsi_ds_pk", "KeyType": "HASH"},
                          {"AttributeName": "gsi_ds_sk", "KeyType": "RANGE"}]}]
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": hash_key, "KeyType": "HASH"},
                   {"AttributeName": range_key, "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in names],
        **extra,
    )
    ctx.on_cleanup(_drop(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ready = _wait(ctx, lambda: ddb.describe_table(TableName=name)["Table"],
                  lambda t: t["TableStatus"] == "ACTIVE" and all(
                      g["IndexStatus"] == "ACTIVE" for g in t.get("GlobalSecondaryIndexes", [])),
                  f"table {name} and its indexes becoming ACTIVE", cap_s=300.0)
    return name, ready["TableArn"]


def _delta_rows(ddb, table, owner):
    pages = ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    return [r for page in pages for r in page["Items"] if r.get("owner", {}).get("S") == owner]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A delta Sync naming deltaIndexName reads the delta table's gsi_ds_pk/gsi_ds_sk index: it returns
    the writes after lastSync that populated the index fields, not one that did not, nor older ones.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-sync.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    base, base_arn = _table(ctx, ddb, label, "owner", "seat")
    delta, delta_arn = _table(ctx, ddb, label, "ds_pk", "ds_sk", index=INDEX)

    role = ctx.unique_name("sim2real-xsvc-seats-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="seats", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem",
                       "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
            "Resource": [base_arn, f"{base_arn}/*", delta_arn, f"{delta_arn}/*"]}]}))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="seats"),
                         "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-seats-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    built = _wait(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation finishing")
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    source = ctx.unique_name("seats_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 60}},
    )
    ctx.on_cleanup(_drop(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                         "NotFoundException"))
    for kind, field, template in (
        ("Mutation", "book", BOOK_REQUEST % {"indexed": "true"}),
        ("Mutation", "bookUnindexed", BOOK_REQUEST % {"indexed": "false"}),
        ("Query", "seats", SEATS_REQUEST % {"index": INDEX}),
    ):
        appsync.create_resolver(apiId=api_id, typeName=kind, fieldName=field,
                                dataSourceName=source, requestMappingTemplate=template,
                                responseMappingTemplate=PASS_THROUGH, syncConfig=VERSIONING)
        ctx.on_cleanup(_drop(lambda k=kind, f=field: appsync.delete_resolver(
            apiId=api_id, typeName=k, fieldName=f), "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def book(field, owner):
        answer = _send(ctx, url, key, BOOK % field, {"o": owner, "s": "row-3", "l": owner})
        want = {field: {"owner": owner, "seat": "row-3", "label": owner, "_version": 1}}
        assert answer.get("data") == want and not answer.get("errors"), (
            f"{field} for {owner!r} must store the seat at _version 1; got {answer!r}"
        )

    def page(since):
        answer = _send(ctx, url, key, SEATS, {"since": since})
        out = (answer.get("data") or {}).get("seats")
        assert isinstance(out, dict) and not answer.get("errors"), f"Sync failed: {answer!r}"
        assert out.get("nextToken") is None, f"a few seats must fit one page of 100: {out!r}"
        assert isinstance(out.get("startedAt"), int), f"Sync returned no startedAt: {out!r}"
        return out

    early = ctx.unique_name("early-")
    book("book", early)
    full = _wait(ctx, lambda: page(None),
                 lambda out: [i["owner"] for i in out["items"]] == [early],
                 "a full Sync returning the one seat booked so far")
    cursor = full["startedAt"]

    indexed = sorted([ctx.unique_name("indexed-"), ctx.unique_name("indexed-")])
    plain = ctx.unique_name("plain-")
    for owner in indexed:
        book("book", owner)
    book("bookUnindexed", plain)

    plain_rows = _delta_rows(ddb, delta, plain)
    assert len(plain_rows) == 1 and "gsi_ds_pk" not in plain_rows[0], (
        f"the unindexed booking must leave one delta row without index fields; got {plain_rows!r}"
    )
    for owner in indexed:
        rows = _delta_rows(ddb, delta, owner)
        assert len(rows) == 1 and "gsi_ds_pk" in rows[0] and "gsi_ds_sk" in rows[0], (
            f"the indexed booking must leave one delta row with both index fields; got {rows!r}"
        )

    changes = _wait(ctx, lambda: page(cursor),
                    lambda out: set(indexed) <= {i["owner"] for i in out["items"]},
                    "the delta Sync returning both indexed bookings")
    owners = sorted(i["owner"] for i in changes["items"])
    assert owners == indexed, (
        f"a delta Sync through {INDEX} must return exactly the two indexed bookings made after "
        f"lastSync, not the unindexed or the earlier one; got {owners!r}"
    )
    for item in changes["items"]:
        assert item["_lastChangedAt"] > cursor and item["label"] == item["owner"], (
            f"the delta record must be the booking made after lastSync={cursor!r}: {item!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
