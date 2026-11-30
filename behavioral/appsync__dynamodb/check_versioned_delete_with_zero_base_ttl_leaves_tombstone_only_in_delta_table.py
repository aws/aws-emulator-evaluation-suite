"""versioned-delete-with-zero-base-ttl-leaves-tombstone-only-in-delta-table."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioned-delete-with-zero-base-ttl-leaves-tombstone-only-in-delta-table"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Note { id: ID! body: String _version: Int _deleted: Boolean _lastChangedAt: AWSTimestamp }
type Query { note(id: ID!): Note }
type Mutation {
  addNote(id: ID!, body: String!): Note
  dropNote(id: ID!, version: Int!): Note
}
schema { query: Query mutation: Mutation }
"""

ADD_REQ = """{
  "version": "2018-05-29",
  "operation": "PutItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "attributeValues": { "body": $util.dynamodb.toDynamoDBJson($ctx.args.body) }
}"""

DROP_REQ = """{
  "version": "2018-05-29",
  "operation": "DeleteItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "_version": $util.toJson($ctx.args.version)
}"""

GET_REQ = """{
  "version": "2018-05-29",
  "operation": "GetItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "consistentRead": true
}"""

PASS_THROUGH = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

FIELDS = "{ id body _version _deleted }"
ADD_Q = f"mutation A($id: ID!, $b: String!) {{ addNote(id: $id, body: $b) {FIELDS} }}"
DROP_Q = f"mutation D($id: ID!, $v: Int!) {{ dropNote(id: $id, version: $v) {FIELDS} }}"
GET_Q = f"query G($id: ID!) {{ note(id: $id) {FIELDS} }}"
VERSION_SYNC = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}


def _gone_ok(undo, *absent_codes):
    """Wrap ``undo`` for cleanup: a listed not-found code means done, any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _budget(ctx, cap_s: float) -> float:
    """A wait bound no longer than the runner allows, never below a short floor."""
    left = ctx.time_left()
    return max(15.0, min(cap_s, (left - 30.0) if left is not None else cap_s))


def _poll(ctx, read, accept, label, cap_s=150.0):
    """Re-read until ``accept`` holds; raise with the final value once the bound is spent."""
    stop = time.monotonic() + _budget(ctx, cap_s)
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: condition not met in time, last value {seen!r}")
        time.sleep(2)


def _send(ctx, url, key, query, variables):
    """Send one GraphQL request to the published endpoint and decode its answer."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()

#: Answers AppSync gives while a just-created role is not yet usable; none reaches the table.
_ROLE_NOT_READY = (
    "is not authorized to perform",
    "The security token included in the request is invalid",
    "Unable to assume role",
)


def _post(ctx, url, key, query, variables):
    """Like ``_send``, repeated while AppSync's use of the new role is still refused a grant."""
    for attempt in range(8):
        body = _send(ctx, url, key, query, variables)
        texts = [e.get("message") or "" for e in body.get("errors") or []]
        if not any(mark in t for t in texts for mark in _ROLE_NOT_READY):
            return body
        remaining = ctx.time_left()
        if remaining is not None and remaining < 60:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the role's grant never reached AppSync: {body.get('errors')!r}")


def _table(ctx, ddb, prefix, keys):
    """An on-demand table keyed by string attributes ``keys`` ((name, HASH|RANGE) pairs)."""
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k, _ in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in keys],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return name


def _delta_rows(ddb, table, note_id):
    """Every delta-table row recorded for ``note_id``, read with a strongly consistent scan."""
    rows, start = [], None
    while True:
        kwargs = {"TableName": table, "ConsistentRead": True}
        if start:
            kwargs["ExclusiveStartKey"] = start
        page = ddb.scan(**kwargs)
        rows += [r for r in page["Items"] if r.get("id") == {"S": note_id}]
        start = page.get("LastEvaluatedKey")
        if not start:
            return rows


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With a base table TTL of 0 a versioned delete removes the base row at once, yet the answer
    and the delta table still carry the item as a tombstone with _deleted true and a new version.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")

    base = _table(ctx, ddb, "sim2real-xsvc-tomb-base-", [("id", "HASH")])
    delta = _table(ctx, ddb, "sim2real-xsvc-tomb-delta-", [("ds_pk", "HASH"), ("ds_sk", "RANGE")])
    arns = [
        _poll(ctx, lambda n=n: ddb.describe_table(TableName=n)["Table"],
              lambda t: t["TableStatus"] == "ACTIVE", f"table {n} active")["TableArn"]
        for n in (base, delta)
    ]

    role_name = ctx.unique_name("sim2real-xsvc-tomb-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def remove_role() -> None:
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="versioned-rw")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_gone_ok(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="versioned-rw", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem",
                                  "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
                       "Resource": arns + [a + "/*" for a in arns]}],
    }))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tomb-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    built = _poll(ctx, lambda: gql.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema build")
    assert built["status"] == "SUCCESS", f"the schema build ended {built!r}"
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    gql.create_data_source(
        apiId=api_id, name="notes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={
            "tableName": base, "awsRegion": ctx.region, "versioned": True,
            "deltaSyncConfig": {"baseTableTTL": 0, "deltaSyncTableName": delta,
                                "deltaSyncTableTTL": 60},
        },
    )
    for type_name, field, template in (("Mutation", "addNote", ADD_REQ),
                                       ("Mutation", "dropNote", DROP_REQ),
                                       ("Query", "note", GET_REQ)):
        gql.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                            dataSourceName="notes", requestMappingTemplate=template,
                            responseMappingTemplate=PASS_THROUGH, syncConfig=VERSION_SYNC)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    note_id = "note-1"
    # Repeats only wait for the new role's grant to reach AppSync.
    added = _poll(ctx, lambda: _post(ctx, url, key, ADD_Q, {"id": note_id, "b": "draft"}),
                  lambda b: not b.get("errors") and (b.get("data") or {}).get("addNote"),
                  "versioned create", cap_s=240.0)["data"]["addNote"]
    assert (added["_version"], added["_deleted"]) == (1, None), f"the create answered {added!r}"
    row = ddb.get_item(TableName=base, Key={"id": {"S": note_id}}, ConsistentRead=True).get("Item")
    assert row is not None and row["_version"] == {"N": "1"}, f"the base row reads {row!r}"

    dropped = _post(ctx, url, key, DROP_Q, {"id": note_id, "v": 1})
    assert not dropped.get("errors"), f"the delete was refused: {dropped.get('errors')!r}"
    tomb = dropped["data"]["dropNote"]
    assert (tomb["id"], tomb["_version"], tomb["_deleted"]) == (note_id, 2, True), (
        f"the delete answered {tomb!r}, expected version 2 marked _deleted true"
    )

    gone = ddb.get_item(TableName=base, Key={"id": {"S": note_id}}, ConsistentRead=True)
    assert "Item" not in gone, f"a TTL of 0 still kept a base row: {gone.get('Item')!r}"
    read = _post(ctx, url, key, GET_Q, {"id": note_id})
    assert not read.get("errors") and read["data"]["note"] is None, (
        f"a read after the delete answered {read!r}, expected a null note"
    )

    history = _poll(ctx, lambda: _delta_rows(ddb, delta, note_id),
                    lambda rows: any(r.get("_deleted") == {"BOOL": True} for r in rows),
                    "delta tombstone")
    marks = sorted((r["_version"]["N"], r.get("_deleted", {}).get("BOOL", False)) for r in history)
    assert marks == [("1", False), ("2", True)], (
        f"the delta table recorded {marks!r}, expected the create then a version-2 tombstone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
