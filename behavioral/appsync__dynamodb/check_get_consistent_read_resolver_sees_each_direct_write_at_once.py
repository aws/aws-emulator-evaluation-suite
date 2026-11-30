"""get-consistent-read-resolver-sees-each-direct-write-at-once."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-consistent-read-resolver-sees-each-direct-write-at-once"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Counter { id: ID! rev: Int note: String }
type Query { counter(id: ID!): Counter }
schema { query: Query }
"""

STRONG_GET = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return ddb.get({ key: { id: ctx.args.id }, consistentRead: true });
}
export function response(ctx) { return ctx.result; }
"""

DEFAULT_GET = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return ddb.get({ key: { id: ctx.args.id } });
}
export function response(ctx) { return ctx.result; }
"""

READ_Q = "query C($id: ID!) { counter(id: $id) { id rev note } }"
RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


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


def _request_object(appsync, code):
    """The DynamoDB request the resolver's request handler builds for id 'c1'."""
    out = appsync.evaluate_code(runtime=RUNTIME, code=code, function="request",
                                context=json.dumps({"arguments": {"id": "c1"}}))
    assert not out.get("error"), f"evaluating the request handler failed: {out!r}"
    return json.loads(out["evaluationResult"])


@tags("dp:endpoint", "axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ddb.get with consistentRead true builds a strongly consistent GetItem, so each item written
    straight to DynamoDB is returned by the very next GraphQL read with no retry.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    strong = _request_object(appsync, STRONG_GET)
    assert strong == {"operation": "GetItem", "key": {"id": {"S": "c1"}},
                      "consistentRead": True}, f"the consistent get built {strong!r}"
    plain = _request_object(appsync, DEFAULT_GET)
    assert plain == {"operation": "GetItem", "key": {"id": {"S": "c1"}}}, (
        f"a get without consistentRead built {plain!r}"
    )

    table = ctx.unique_name("sim2real-xsvc-cread-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = _wait_for(lambda: ddb.describe_table(TableName=table)["Table"],
                          lambda t: t["TableStatus"] == "ACTIVE", "table ACTIVE")["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-cread-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        iam.delete_role_policy(RoleName=role, PolicyName="read")
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-cread-"),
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
    appsync.create_data_source(apiId=api_id, name="counters", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="counter",
                            dataSourceName="counters", runtime=RUNTIME, code=STRONG_GET)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def put(rev):
        ddb.put_item(TableName=table, Item={"id": {"S": "c1"}, "rev": {"N": str(rev)},
                                            "note": {"S": f"revision {rev}"}})

    put(0)
    # Only these first reads repeat, and only until the new role's grant is in effect everywhere.
    _settle(lambda: _graphql(ctx, url, api_key, READ_Q, {"id": "c1"}),
            lambda r: (r.get("data") or {}).get("counter") is not None, "resolver read")

    seen = []
    for rev in (1, 2, 3, 4):
        put(rev)
        out = _graphql(ctx, url, api_key, READ_Q, {"id": "c1"})
        seen.append((out.get("data") or {}).get("counter") or out)
    want = [{"id": "c1", "rev": r, "note": f"revision {r}"} for r in (1, 2, 3, 4)]
    assert seen == want, f"reads right after each write returned {seen!r}, expected {want!r}"

    ddb.delete_item(TableName=table, Key={"id": {"S": "c1"}})
    gone = _graphql(ctx, url, api_key, READ_Q, {"id": "c1"})
    assert gone == {"data": {"counter": None}}, f"the read after a direct delete gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
