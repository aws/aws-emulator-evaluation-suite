"""vtl-null-argument-removes-stored-attribute-omitted-argument-keeps-it."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-null-argument-removes-stored-attribute-omitted-argument-keeps-it"
GROUP = "vtl-update-requests"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Item { id: ID! title: String author: String note: String }
type Query { health: String }
type Mutation { revise(id: ID!, title: String, author: String, note: String): Item }
schema { query: Query mutation: Mutation }
"""

ACTIONS = ["dynamodb:UpdateItem"]

# SET every argument given a value, REMOVE every argument given an explicit null; an argument the
# caller leaves out is not in the argument map at all, so its attribute is left as stored.
REQUEST = """#set($names = {})
#set($values = {})
#set($sets = [])
#set($drops = [])
#foreach($arg in $ctx.args.entrySet())
#if($arg.key != "id")
$util.qr($names.put("#f_${arg.key}", $arg.key))
#if($util.isNull($arg.value))
$util.qr($drops.add("#f_${arg.key}"))
#else
$util.qr($sets.add("#f_${arg.key} = :v_${arg.key}"))
$util.qr($values.put(":v_${arg.key}", $util.dynamodb.toDynamoDB($arg.value)))
#end
#end
#end
#set($expr = "")
#if($sets.size() > 0)
#set($expr = "SET")
#foreach($s in $sets)#set($expr = "${expr} ${s}")#if($foreach.hasNext)#set($expr = "${expr},")#end#end
#end
#if($drops.size() > 0)
#set($expr = "${expr} REMOVE")
#foreach($d in $drops)#set($expr = "${expr} ${d}")#if($foreach.hasNext)#set($expr = "${expr},")#end#end
#end
{
  "version": "2018-05-29",
  "operation": "UpdateItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "update": {
    "expression": "$expr",
    "expressionNames": $util.toJson($names),
    "expressionValues": $util.toJson($values)
  }
}
"""

RESPONSE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)
"""


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _make_table(ctx: Any, ddb: Any) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-nullupd-")
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _make_role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role AppSync assumes, with an inline grant on the one table."""
    name = ctx.unique_name("sim2real-xsvc-nullupd-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ACTIONS, "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="writes", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="writes"), "NoSuchEntity"))
    return arn


def _make_api(ctx: Any, appsync: Any) -> tuple[str, str, str]:
    """An API-key GraphQL API with SCHEMA active; returns its id, GraphQL URL and key."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-nullupd-api-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, expires=int(time.time()) + 2 * 86400)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    status: dict = {}
    while time.monotonic() < deadline:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"], key
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        time.sleep(2)
    raise AssertionError(f"schema did not become active: {status!r}")


def _post(ctx: Any, url: str, key: str, query: str, variables: dict) -> dict:
    """One GraphQL request to the published endpoint, authenticated by the API key."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(ctx.endpoint_url(url), data=body, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})
    tls = _tls(ctx.http_verify)
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": exc.read().decode(errors="replace")}


def _until_role_usable(ctx: Any, url: str, key: str, query: str, variables: dict) -> dict:
    """Send ``query``, resending while the new role cannot yet be assumed by AppSync."""
    answer: dict = {}
    for attempt in range(10):
        answer = _post(ctx, url, key, query, variables)
        text = json.dumps(answer.get("errors") or []).lower()
        if "assume" not in text and "not authorized" not in text:
            return answer
        if _time_left(ctx) < 30:
            break
        time.sleep(min(2 * 2 ** attempt, 16, max(1.0, _time_left(ctx) - 30)))
    return answer


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """An argument passed as an explicit null reaches the UpdateItem resolver as a null entry, so
    its attribute is removed from the stored item, while an omitted argument leaves its attribute.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-updateitem.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _make_table(ctx, ddb)
    role_arn = _make_role(ctx, iam, table_arn)
    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(apiId=api_id, name="writes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="writes"), "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="revise", dataSourceName="writes",
                            kind="UNIT", requestMappingTemplate=REQUEST, responseMappingTemplate=RESPONSE)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="revise"), "NotFoundException"))

    item_id = ctx.unique_name("doc-")
    ddb.put_item(TableName=table, Item={
        "id": {"S": item_id}, "title": {"S": "first title"}, "author": {"S": "Jane Doe"}, "note": {"S": "draft"}})

    doc = 'mutation R($id: ID!) { revise(id: $id, title: null, note: "final") { id title author note } }'
    answer = _until_role_usable(ctx, url, key, doc, {"id": item_id})
    assert not answer.get("errors"), f"the update answered errors: {answer!r}"
    expected = {"id": item_id, "title": None, "author": "Jane Doe", "note": "final"}
    assert answer.get("data") == {"revise": expected}, f"the update returned {answer.get('data')!r}"

    item = ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True).get("Item")
    assert item == {"id": {"S": item_id}, "author": {"S": "Jane Doe"}, "note": {"S": "final"}}, (
        f"after the null title and omitted author the stored item is {item!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
