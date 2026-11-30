"""to-binary-set-writes-dynamodb-binary-set-of-decoded-bytes."""
from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "to-binary-set-writes-dynamodb-binary-set-of-decoded-bytes"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Blob { id: ID! chunks: [String] }
type Query { readChunks(id: ID!): Blob }
type Mutation { storeChunks(id: ID!, chunks: [String!]!): Blob }
schema { query: Query mutation: Mutation }
"""

STORE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: { chunks: util.dynamodb.toBinarySet(ctx.args.chunks) },
  };
}
export function response(ctx) { return ctx.result; }
"""

READ = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           consistentRead: true };
}
export function response(ctx) { return ctx.result; }
"""

STORE_Q = "mutation W($id: ID!, $c: [String!]!) { storeChunks(id: $id, chunks: $c) { id } }"
READ_Q = "query R($id: ID!) { readChunks(id: $id) { id chunks } }"
RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

PAYLOADS = [b"\x00\x01\x02\xff", b"sensor-frame", b"\x89PNG\r\n"]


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


def _wait_for(read, done, what, budget_s=150.0):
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


def _graphql(ctx, url, api_key, query, variables):
    """POST one GraphQL request authorised by the API key; returns the decoded JSON body."""
    req = urllib.request.Request(
        url, data=json.dumps({"query": query, "variables": variables}).encode(), method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key},
    )
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


@tags("dp:endpoint", "axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """util.dynamodb.toBinarySet stores base64 strings as a DynamoDB binary set of the decoded
    bytes, which DynamoDB then extends with set semantics and a resolver reads back as base64.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/dynamodb-helpers-in-util-dynamodb-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-bset-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = _wait_for(lambda: ddb.describe_table(TableName=table)["Table"],
                          lambda t: t["TableStatus"] == "ACTIVE", "table ACTIVE")["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-bset-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        iam.delete_role_policy(RoleName=role, PolicyName="rw")
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="rw", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
                       "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bset-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _wait_for(lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(apiId=api_id, name="blobs", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for type_name, field, code in (("Mutation", "storeChunks", STORE),
                                   ("Query", "readChunks", READ)):
        appsync.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                                dataSourceName="blobs", runtime=RUNTIME, code=code)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    encoded = [base64.b64encode(p).decode() for p in PAYLOADS]
    # The repeats wait only until the new role's grant is in effect everywhere.
    stored = _settle(lambda: _graphql(ctx, url, api_key, STORE_Q, {"id": "b1", "c": encoded}),
                       lambda r: (r.get("data") or {}).get("storeChunks") is not None,
                       "binary set write")
    assert stored["data"]["storeChunks"] == {"id": "b1"}, f"the write returned {stored!r}"

    raw = ddb.get_item(TableName=table, Key={"id": {"S": "b1"}}, ConsistentRead=True)["Item"]
    assert set(raw) == {"id", "chunks"} and set(raw["chunks"]) == {"BS"}, (
        f"the stored item is {raw!r}, expected chunks as a binary set"
    )
    assert sorted(raw["chunks"]["BS"]) == sorted(PAYLOADS), (
        f"the binary set holds {raw['chunks']['BS']!r}, expected the decoded payloads {PAYLOADS!r}"
    )

    extra = b"appended-by-dynamodb"
    ddb.update_item(TableName=table, Key={"id": {"S": "b1"}},
                    UpdateExpression="ADD chunks :more",
                    ExpressionAttributeValues={":more": {"BS": [PAYLOADS[0], extra]}})
    merged = ddb.get_item(TableName=table, Key={"id": {"S": "b1"}}, ConsistentRead=True)["Item"]
    assert sorted(merged["chunks"]["BS"]) == sorted(PAYLOADS + [extra]), (
        f"ADD to the binary set gave {merged['chunks']!r}, expected one new member"
    )

    read = _graphql(ctx, url, api_key, READ_Q, {"id": "b1"})
    chunks = ((read.get("data") or {}).get("readChunks") or {}).get("chunks")
    want = sorted(base64.b64encode(p).decode() for p in PAYLOADS + [extra])
    assert chunks is not None and sorted(chunks) == want, (
        f"the resolver read back {read!r}, expected the base64 of all four members"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
