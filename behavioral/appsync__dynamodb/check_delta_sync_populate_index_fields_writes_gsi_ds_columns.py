"""delta-sync-populate-index-fields-writes-gsi-ds-columns."""
from __future__ import annotations

import datetime
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delta-sync-populate-index-fields-writes-gsi-ds-columns"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Slot {
  owner: String!
  slot: String!
  label: String
  _version: Int
}
type Query { ping: String }
type Mutation {
  putIndexed(owner: String!, slot: String!, label: String!): Slot
  putUnindexed(owner: String!, slot: String!, label: String!): Slot
}
schema { query: Query mutation: Mutation }
"""

PUT_INDEXED = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  const { owner, slot, label } = ctx.args;
  return ddb.put({ key: { owner, slot }, item: { label },
                   customPartitionKey: 'owner', populateIndexFields: true });
}
export function response(ctx) { return ctx.result; }
"""

PUT_UNINDEXED = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  const { owner, slot, label } = ctx.args;
  return ddb.put({ key: { owner, slot }, item: { label }, customPartitionKey: 'owner' });
}
export function response(ctx) { return ctx.result; }
"""

PUT_MUTATION = """mutation M($o: String!, $s: String!, $l: String!) {
  %s(owner: $o, slot: $s, label: $l) { owner slot label _version }
}"""

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
TAG = {"sim2real": CHECK}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, budget_s=180.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _settle(call, ok, what, streak=4, budget_s=240.0):
    """Call until ``ok`` holds ``streak`` times in a row: a new role is assumed unevenly at first."""
    deadline = time.monotonic() + budget_s
    run_of = 0
    while True:
        value = call()
        run_of = run_of + 1 if ok(value) else 0
        if run_of >= streak:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not succeed {streak} times running; last {value!r}")
        time.sleep(1)


def _post(ctx, url, api_key, query, variables):
    """POST one GraphQL request with the API key; returns the decoded JSON body."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key},
    )
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


def _mutate(ctx, url, api_key, field, variables):
    """Run one put mutation; returns the decoded response body."""
    return _post(ctx, url, api_key, PUT_MUTATION % field, variables)


def _table(ctx, ddb, hash_key, range_key):
    name = ctx.unique_name("sim2real-xsvc-dsync-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": hash_key, "KeyType": "HASH"},
                   {"AttributeName": range_key, "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": hash_key, "AttributeType": "S"},
                              {"AttributeName": range_key, "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: ddb.delete_table(TableName=n),
                             "ResourceNotFoundException"))
    arn = _wait_for(lambda: ddb.describe_table(TableName=name)["Table"],
                    lambda t: t["TableStatus"] == "ACTIVE", f"table {name} ACTIVE")["TableArn"]
    return name, arn


def _role(ctx, iam, table_arns):
    name = ctx.unique_name("sim2real-xsvc-dsync-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop():
        iam.delete_role_policy(RoleName=name, PolicyName="tables")
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                   "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
        "Resource": [r for a in table_arns for r in (a, f"{a}/*")]}]}
    iam.put_role_policy(RoleName=name, PolicyName="tables", PolicyDocument=json.dumps(grant))
    return arn


def _delta_record(ddb, table, owner):
    items = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    return [i for i in items if i.get("owner", {}).get("S") == owner]


@tags("dp:endpoint", "axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A versioned put with customPartitionKey and populateIndexFields writes gsi_ds_pk and
    gsi_ds_sk into its delta sync record; the same put without populateIndexFields writes neither.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    base, base_arn = _table(ctx, ddb, "owner", "slot")
    delta, delta_arn = _table(ctx, ddb, "ds_pk", "ds_sk")
    role_arn = _role(ctx, iam, [base_arn, delta_arn])

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-dsync-"),
                                     authenticationType="API_KEY", tags=TAG)["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _wait_for(lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    source = ctx.unique_name("slots_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": base, "awsRegion": ctx.region, "versioned": True,
                        "deltaSyncConfig": {"baseTableTTL": 60, "deltaSyncTableName": delta,
                                            "deltaSyncTableTTL": 60}},
    )
    for field, code in (("putIndexed", PUT_INDEXED), ("putUnindexed", PUT_UNINDEXED)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName=source, runtime=RUNTIME, code=code,
                                syncConfig={"conflictDetection": "VERSION",
                                            "conflictHandler": "OPTIMISTIC_CONCURRENCY"})

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    warm = iter(range(100))
    # Distinct warm-up owners, repeated only until the new role's grant is in effect everywhere.
    _settle(lambda: _mutate(ctx, url, api_key, "putIndexed",
                            {"o": f"warm-{next(warm)}", "s": "slot-0", "l": "warm"}),
            lambda r: (r.get("data") or {}).get("putIndexed") is not None, "warm-up put")
    indexed_owner, plain_owner = "owner-indexed", "owner-plain"
    written = {}
    for field, owner in (("putIndexed", indexed_owner), ("putUnindexed", plain_owner)):
        out = _mutate(ctx, url, api_key, field, {"o": owner, "s": "slot-7", "l": "first"})
        got = (out.get("data") or {}).get(field)
        assert got == {"owner": owner, "slot": "slot-7", "label": "first", "_version": 1}, (
            f"{field} returned {out!r}, expected the item at _version 1"
        )
        written[owner] = got

    indexed = _wait_for(lambda: _delta_record(ddb, delta, indexed_owner), lambda r: len(r) == 1,
                        "one delta record for the indexed put")[0]
    changed_ms = int(indexed["_lastChangedAt"]["N"])
    changed = datetime.datetime.fromtimestamp(changed_ms / 1000, tz=datetime.timezone.utc)
    day = changed.strftime("%Y-%m-%d")
    clock = f"{changed.strftime('%H:%M:%S')}.{changed_ms % 1000:03d}"
    # The date, time and version come from the record's own change time; the prefix is the base table.
    expected = {
        "gsi_ds_pk": f"{base}:{day}",
        "gsi_ds_sk": f"{clock}:{indexed_owner}#slot-7:1",
        "ds_pk": f"{base}:{day}:{indexed_owner}",
        "ds_sk": f"{clock}:slot-7:1",
    }
    actual = {k: indexed.get(k, {}).get("S") for k in expected}
    assert actual == expected, f"delta record keys were {actual!r}, expected {expected!r}"
    assert int(indexed["_ttl"]["N"]) == changed_ms // 1000 + 60 * 60, (
        f"delta _ttl was {indexed['_ttl']!r}, expected the change time plus 60 minutes"
    )

    plain = _wait_for(lambda: _delta_record(ddb, delta, plain_owner), lambda r: len(r) == 1,
                      "one delta record for the unindexed put")[0]
    assert "gsi_ds_pk" not in plain and "gsi_ds_sk" not in plain, (
        f"a put without populateIndexFields wrote index columns: {plain!r}"
    )
    plain_day = datetime.datetime.fromtimestamp(
        int(plain["_lastChangedAt"]["N"]) / 1000, tz=datetime.timezone.utc).strftime("%Y-%m-%d")
    assert plain["ds_pk"]["S"] == f"{base}:{plain_day}:{plain_owner}", (
        f"ds_pk for the unindexed put was {plain['ds_pk']!r}, expected the custom partition key"
    )

    stored = ddb.get_item(TableName=base, ConsistentRead=True,
                          Key={"owner": {"S": indexed_owner}, "slot": {"S": "slot-7"}})["Item"]
    assert stored["label"] == {"S": "first"} and stored["_version"] == {"N": "1"}, (
        f"the base table holds {stored!r}, expected label 'first' at _version 1"
    )
    assert not {"gsi_ds_pk", "gsi_ds_sk", "ds_pk", "ds_sk"} & set(stored), (
        f"delta sync key columns leaked into the base table item: {sorted(stored)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
