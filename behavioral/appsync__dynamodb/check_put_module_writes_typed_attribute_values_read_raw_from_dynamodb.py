"""put-module-writes-typed-attribute-values-read-raw-from-dynamodb."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-module-writes-typed-attribute-values-read-raw-from-dynamodb"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Place { city: String zip: Int }
type Member {
  id: ID!
  name: String
  age: Int
  ratio: Float
  active: Boolean
  nickname: String
  scores: [Int]
  home: Place
}
input PlaceInput { city: String zip: Int }
type Query { ping: String }
type Mutation {
  saveMember(id: ID!, name: String, age: Int, ratio: Float, active: Boolean,
             nickname: String, scores: [Int], home: PlaceInput): Member
}
schema { query: Query mutation: Mutation }
"""

SAVE = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  const { id, ...rest } = ctx.args;
  return ddb.put({ key: { id }, item: rest });
}
export function response(ctx) { return ctx.result; }
"""

SAVE_Q = """mutation M($id: ID!, $n: String, $a: Int, $r: Float, $act: Boolean, $nick: String,
                  $s: [Int], $h: PlaceInput) {
  saveMember(id: $id, name: $n, age: $a, ratio: $r, active: $act, nickname: $nick,
             scores: $s, home: $h) { id name age ratio active nickname scores home { city zip } }
}"""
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


@tags("dp:endpoint", "axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ddb.put builds a PutItem request whose item attributes carry DynamoDB types (S, N, BOOL,
    NULL, L, M); DynamoDB stores exactly those types and the resolver returns the item as JSON.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    built = appsync.evaluate_code(runtime=RUNTIME, code=SAVE, function="request", context=json.dumps(
        {"arguments": {"id": "m0", "name": "Ada", "active": False}}))
    assert not built.get("error"), f"evaluating the request handler failed: {built!r}"
    request = json.loads(built["evaluationResult"])
    assert request == {"operation": "PutItem", "key": {"id": {"S": "m0"}},
                       "attributeValues": {"name": {"S": "Ada"}, "active": {"BOOL": False}}}, (
        f"ddb.put built {request!r}"
    )

    table = ctx.unique_name("sim2real-xsvc-typed-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = _wait_for(lambda: ddb.describe_table(TableName=table)["Table"],
                          lambda t: t["TableStatus"] == "ACTIVE", "table ACTIVE")["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-typed-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        iam.delete_role_policy(RoleName=role, PolicyName="put")
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-typed-"),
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
    appsync.create_data_source(apiId=api_id, name="members", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="saveMember",
                            dataSourceName="members", runtime=RUNTIME, code=SAVE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    args = {"id": "m1", "n": "Grace", "a": 41, "r": 0.25, "act": True, "nick": None,
            "s": [7, 3, 7], "h": {"city": "Springfield", "zip": 12345}}
    # The repeats wait only until the new role's grant is in effect everywhere.
    out = _settle(lambda: _graphql(ctx, url, api_key, SAVE_Q, args),
                    lambda r: (r.get("data") or {}).get("saveMember") is not None, "put mutation")
    echoed = out["data"]["saveMember"]
    assert echoed == {"id": "m1", "name": "Grace", "age": 41, "ratio": 0.25, "active": True,
                      "nickname": None, "scores": [7, 3, 7],
                      "home": {"city": "Springfield", "zip": 12345}}, (
        f"the resolver returned {echoed!r}"
    )

    raw = ddb.get_item(TableName=table, Key={"id": {"S": "m1"}}, ConsistentRead=True)["Item"]
    want = {
        "id": {"S": "m1"},
        "name": {"S": "Grace"},
        "age": {"N": "41"},
        "ratio": {"N": "0.25"},
        "active": {"BOOL": True},
        "nickname": {"NULL": True},
        "scores": {"L": [{"N": "7"}, {"N": "3"}, {"N": "7"}]},
        "home": {"M": {"city": {"S": "Springfield"}, "zip": {"N": "12345"}}},
    }
    assert raw == want, f"DynamoDB stored {raw!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
