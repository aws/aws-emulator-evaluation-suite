"""appsync-transact-write-with-empty-transact-items-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-write-with-empty-transact-items-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { ping: String }
type Mutation { stamp(ids: [ID!]!, note: String!): [ID] }
schema { query: Query mutation: Mutation }
"""

# One PutItem per id in the argument; an empty list leaves transactItems empty.
STAMP_REQUEST = """#set($writes = [])
#foreach($id in $ctx.args.ids)
  $util.qr($writes.add({
    "table": "%(table)s",
    "operation": "PutItem",
    "key": { "id": $util.dynamodb.toDynamoDB($id) },
    "attributeValues": { "note": $util.dynamodb.toDynamoDB($ctx.args.note) }
  }))
#end
{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": $util.toJson($writes)
}"""

STAMP_RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
#set($ids = [])
#foreach($k in $ctx.result.keys)
  $util.qr($ids.add($k.id))
#end
$util.toJson($ids)"""

STAMP = "mutation S($ids: [ID!]!, $n: String!) { stamp(ids: $ids, note: $n) }"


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




def _items(ddb, table):
    pages = ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    return sorted((i["id"]["S"], i["note"]["S"]) for page in pages for i in page["Items"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems resolver whose transactItems array is empty fails its field and writes
    nothing, while the same template given one id writes that item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-stamp-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
    )
    ctx.on_cleanup(_drop(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    table_arn = _wait(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                      lambda t: t["TableStatus"] == "ACTIVE", "the table becoming ACTIVE")["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-stamp-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="stamps", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}]}))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="stamps"),
                         "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-stamp-"),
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

    source = ctx.unique_name("stamps_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_drop(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                         "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="stamp",
                            dataSourceName=source,
                            requestMappingTemplate=STAMP_REQUEST % {"table": table},
                            responseMappingTemplate=STAMP_RESPONSE)
    ctx.on_cleanup(_drop(lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation",
                                                         fieldName="stamp"), "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    first = ctx.unique_name("stamp-")
    one = _send(ctx, url, key, STAMP, {"ids": [first], "n": "one"})
    assert one.get("data") == {"stamp": [first]} and not one.get("errors"), (
        f"a transaction of one PutItem must succeed and report its key; got {one!r}"
    )
    assert _items(ddb, table) == [(first, "one")], (
        f"the one-item transaction did not store exactly its item: {_items(ddb, table)!r}"
    )

    empty = _send(ctx, url, key, STAMP, {"ids": [], "n": "none"})
    errors = empty.get("errors") or []
    assert empty.get("data") == {"stamp": None} and len(errors) == 1, (
        f"a transaction with no request items must fail the field with one error; got {empty!r}"
    )
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("MappingTemplate",
                   "TransactWriteItems requires at least one transact write item to be provided."), (
        f"the empty transaction answered {got!r}"
    )
    assert _items(ddb, table) == [(first, "one")], (
        f"the refused transaction changed the table: {_items(ddb, table)!r}"
    )

    second = ctx.unique_name("stamp-")
    again = _send(ctx, url, key, STAMP, {"ids": [second], "n": "two"})
    assert again.get("data") == {"stamp": [second]} and not again.get("errors"), (
        f"the same resolver given one id again must succeed; got {again!r}"
    )
    assert _items(ddb, table) == sorted([(first, "one"), (second, "two")]), (
        f"the table must hold the two one-item writes and nothing else: {_items(ddb, table)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
