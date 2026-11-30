"""appsync-dynamic-update-template-adds-one-to-version-whatever-arguments-arrive."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-dynamic-update-template-adds-one-to-version-whatever-arguments-arrive"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

LABEL = [{"Key": "sim2real", "Value": CHECK}]

SDL = """
type Doc {
  id: ID!
  title: String
  author: String
  version: Int
}
type Query {
  readDoc(id: ID!): Doc
}
type Mutation {
  reviseDoc(id: ID!, title: String, author: String, expectedVersion: Int!): Doc
}
schema { query: Query mutation: Mutation }
"""

READ_REQ = """{
  "version": "2017-02-28",
  "operation": "GetItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "consistentRead": true
}"""

# Each supplied argument other than id and expectedVersion is SET, an explicit null is REMOVEd,
# an omitted one is left alone, and "version" is always ADDed by 1 under a version condition.
REVISE_REQ = """#set($names = { "#ver": "version" })
#set($vals = { ":one": { "N": 1 } })
#set($setParts = [])
#set($dropParts = [])
#foreach($arg in $ctx.args.entrySet())
  #if($arg.key != "id" && $arg.key != "expectedVersion")
    $util.qr($names.put("#a_${arg.key}", $arg.key))
    #if($util.isNull($arg.value))
      $util.qr($dropParts.add("#a_${arg.key}"))
    #else
      $util.qr($setParts.add("#a_${arg.key} = :a_${arg.key}"))
      $util.qr($vals.put(":a_${arg.key}", $util.dynamodb.toDynamoDB($arg.value)))
    #end
  #end
#end
#set($expr = "ADD #ver :one")
#if($setParts.size() > 0)
  #set($joined = "")
  #foreach($p in $setParts)#if($foreach.count > 1)#set($joined = "${joined}, ")#end#set($joined = "${joined}${p}")#end
  #set($expr = "SET ${joined} ${expr}")
#end
#if($dropParts.size() > 0)
  #set($joined = "")
  #foreach($p in $dropParts)#if($foreach.count > 1)#set($joined = "${joined}, ")#end#set($joined = "${joined}${p}")#end
  #set($expr = "${expr} REMOVE ${joined}")
#end
{
  "version": "2017-02-28",
  "operation": "UpdateItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "update": {
    "expression": "$expr",
    "expressionNames": $util.toJson($names),
    "expressionValues": $util.toJson($vals)
  },
  "condition": {
    "expression": "#cv = :expected",
    "expressionNames": { "#cv": "version" },
    "expressionValues": { ":expected": $util.dynamodb.toDynamoDBJson($ctx.args.expectedVersion) }
  }
}"""

PASS_THROUGH = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

ARG_TYPES = {"id": "ID!", "expectedVersion": "Int!", "title": "String", "author": "String"}

READ = "query Read($id: ID!) { readDoc(id: $id) { id title author version } }"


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


def _make_table(ctx, ddb):
    name = ctx.unique_name("sim2real-xsvc-docs-")
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=LABEL,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
    )

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_gone(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _make_role(ctx, iam, table_arn):
    name = ctx.unique_name("sim2real-xsvc-docs-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"],
        "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="doc-table", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="doc-table"),
                         "NoSuchEntity"))
    return arn


def _make_api(ctx, appsync):
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-docs-api-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]

    def drop() -> None:
        appsync.delete_graphql_api(apiId=api_id)
        _until(ctx, lambda: _api_present(appsync, api_id), lambda p: not p, "API deletion", 60.0)

    ctx.on_cleanup(_gone(drop, "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended in {state!r}, expected 'SUCCESS'"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    return api_id, api["graphqlApi"]["uris"]["GRAPHQL"], key


def _api_present(appsync, api_id) -> bool:
    try:
        appsync.get_graphql_api(apiId=api_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return False
        raise
    return True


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


def _graphql(ctx, url, key, query, variables):
    """POST one GraphQL operation with the API key; the parsed JSON body."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})

    def send():
        try:
            with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise AssertionError(f"GraphQL POST answered HTTP {exc.code}: {exc.read()[:300]!r}")

    return _past_role_propagation(ctx, send)


def _stored(ddb, table, doc_id):
    return ddb.get_item(TableName=table, Key={"id": {"S": doc_id}}, ConsistentRead=True).get("Item")


def _revise(ctx, url, key, variables):
    """reviseDoc naming only the arguments in ``variables``, so an omitted one is never sent."""
    decl = ", ".join(f"${k}: {ARG_TYPES[k]}" for k in variables)
    args = ", ".join(f"{k}: ${k}" for k in variables)
    query = f"mutation Revise({decl}) {{ reviseDoc({args}) {{ id title author version }} }}"
    out = _graphql(ctx, url, key, query, variables)
    return out.get("errors"), (out.get("data") or {}).get("reviseDoc")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A dynamic UpdateItem template adds exactly 1 to version on every call, whichever arguments
    were sent, SETs supplied fields, REMOVEs explicit nulls, and a stale expectedVersion is refused.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-updateitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, published, key = _make_api(ctx, appsync)
    source = ctx.unique_name("docs_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for type_name, field, request in (("Query", "readDoc", READ_REQ),
                                      ("Mutation", "reviseDoc", REVISE_REQ)):
        appsync.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                                dataSourceName=source, requestMappingTemplate=request,
                                responseMappingTemplate=PASS_THROUGH)
    url = ctx.endpoint_url(published)

    doc_id = "doc-7"
    ddb.put_item(TableName=table, Item={"id": {"S": doc_id}, "title": {"S": "draft"},
                                        "author": {"S": "ana"}, "version": {"N": "1"}})
    # The new role becomes usable a little after it is created; read until the resolver answers.
    seeded = _until(ctx, lambda: (_graphql(ctx, url, key, READ, {"id": doc_id}).get("data") or {})
                    .get("readDoc"), lambda d: d is not None, "the first read through the new role")
    assert seeded == {"id": doc_id, "title": "draft", "author": "ana", "version": 1}, (
        f"the resolver read the directly written item as {seeded!r}"
    )

    steps = [
        ({"title": "second"}, {"title": "second", "author": "ana", "version": 2}),
        ({"author": "ben"}, {"title": "second", "author": "ben", "version": 3}),
        ({}, {"title": "second", "author": "ben", "version": 4}),
        ({"title": None}, {"title": None, "author": "ben", "version": 5}),
    ]
    for sent, want in steps:
        expected = want["version"] - 1
        errors, got = _revise(ctx, url, key, {"id": doc_id, "expectedVersion": expected, **sent})
        assert errors is None, f"revising with {sent!r} at version {expected} failed: {errors!r}"
        assert got == {"id": doc_id, **want}, (
            f"revising with {sent!r} at version {expected} returned {got!r}, expected {want!r}"
        )
    item = _stored(ddb, table, doc_id)
    assert item == {"id": {"S": doc_id}, "author": {"S": "ben"}, "version": {"N": "5"}}, (
        f"after four revisions DynamoDB holds {item!r}, expected version 5 with title removed"
    )

    errors, got = _revise(ctx, url, key, {"id": doc_id, "expectedVersion": 3, "author": "cy"})
    assert got is None and errors, f"a stale expectedVersion was accepted: data={got!r}"
    refusal = (errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0])
    assert refusal == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"a stale expectedVersion was refused as {refusal!r}"
    )
    item = _stored(ddb, table, doc_id)
    assert item["version"] == {"N": "5"} and item["author"] == {"S": "ben"}, (
        f"the refused revision changed the item to {item!r}"
    )

    errors, got = _revise(ctx, url, key, {"id": doc_id, "expectedVersion": 5, "author": "cy"})
    assert errors is None and got == {"id": doc_id, "title": None, "author": "cy", "version": 6}, (
        f"the same revision at the current version gave data={got!r} errors={errors!r}"
    )
    item = _stored(ddb, table, doc_id)
    assert item == {"id": {"S": doc_id}, "author": {"S": "cy"}, "version": {"N": "6"}}, (
        f"after the accepted revision DynamoDB holds {item!r}, expected author cy at version 6"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
