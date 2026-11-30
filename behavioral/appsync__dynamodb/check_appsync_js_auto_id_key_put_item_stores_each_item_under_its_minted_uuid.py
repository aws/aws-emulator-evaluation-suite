"""appsync-js-auto-id-key-put-item-stores-each-item-under-its-minted-uuid."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-auto-id-key-put-item-stores-each-item-under-its-minted-uuid"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_SCHEMA = """
type Note { id: ID! body: String }
type Query { note(id: ID!): Note }
type Mutation { addNote(body: String!): Note }
schema { query: Query mutation: Mutation }
"""

_RESPONSE = """
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

# The client sends only the body; the key is minted inside the resolver, and the condition
# makes a key that is already taken a refusal rather than an overwrite.
_ADD = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: util.autoId() }),
    attributeValues: util.dynamodb.toMapValues({ body: ctx.args.body }),
    condition: { expression: 'attribute_not_exists(id)' },
  };
}
""" + _RESPONSE

_READ = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           consistentRead: true };
}
""" + _RESPONSE

_ADD_DOC = "mutation A($b: String!) { addNote(body: $b) { id body } }"
_READ_DOC = "query R($i: ID!) { note(id: $i) { id body } }"


def _gone(fn, *missing: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _graphql(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """POST one GraphQL document to the API's published endpoint and decode the reply."""
    target, headers = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target, method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key, **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            code, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        code, text = exc.code, exc.read().decode()
    assert code == 200, f"GraphQL POST answered HTTP {code}: {text[:400]!r}"
    return json.loads(text)


def _propagating(error: dict) -> bool:
    """An answer meaning the data source role or its policy is not yet usable."""
    return error.get("errorType") == "Unauthorized" or (
        "is not authorized to perform" in (error.get("message") or ""))


def _once_role_works(ctx, url, key, query, variables) -> dict:
    """Repeat a call while AppSync cannot yet assume the new data source role."""
    for attempt in range(8):
        body = _graphql(ctx, url, key, query, variables)
        errs = body.get("errors") or []
        if not errs or not _propagating(errs[0]):
            return body
        time.sleep(min(2 ** attempt, 8, max(1.0, (ctx.time_left() or 300.0) - 30)))
    raise AssertionError(f"the data source role was never assumable: {body!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver keying PutItem with util.autoId() stores each write under a new UUID the client
    never sent, so two identical mutations make two DynamoDB items, each readable by its own id.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-notes-")
    role = ctx.unique_name("sim2real-xsvc-notes-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    iam.put_role_policy(RoleName=role, PolicyName="notes-rw", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
            "Resource": table_arn}]}))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-notes-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300.0) - 60))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"the schema did not build: {status!r}"

    appsync.create_data_source(apiId=api_id, name="notes", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="addNote",
                            dataSourceName="notes", runtime=_JS, code=_ADD)
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="note",
                            dataSourceName="notes", runtime=_JS, code=_READ)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    first = _once_role_works(ctx, url, key, _ADD_DOC, {"b": "same text"})
    second = _graphql(ctx, url, key, _ADD_DOC, {"b": "same text"})
    minted = []
    for body in (first, second):
        note = (body.get("data") or {}).get("addNote")
        assert "errors" not in body and note is not None, (
            f"the keyed-by-autoId put failed: {body!r}"
        )
        assert note["body"] == "same text", f"the put returned another body: {note!r}"
        assert _UUID.fullmatch(note["id"]), f"the minted id is not a lowercase UUID: {note['id']!r}"
        minted.append(note["id"])
    assert minted[0] != minted[1], f"two puts minted the same id {minted[0]!r}"

    # DynamoDB holds both writes, each under the key the resolver minted for it.
    for ident in minted:
        stored = ddb.get_item(TableName=table, Key={"id": {"S": ident}},
                              ConsistentRead=True).get("Item")
        assert stored == {"id": {"S": ident}, "body": {"S": "same text"}}, (
            f"DynamoDB has no item under the returned id: {stored!r}"
        )
    items = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    keys = sorted(item["id"]["S"] for item in items)
    assert keys == sorted(minted), f"the table holds keys other than the two minted ids: {keys!r}"

    # Each minted id is a working key back through the API.
    for ident in minted:
        read = _graphql(ctx, url, key, _READ_DOC, {"i": ident})
        assert read == {"data": {"note": {"id": ident, "body": "same text"}}}, (
            f"the note did not read back by its minted id: {read!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
