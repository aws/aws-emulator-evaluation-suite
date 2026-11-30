"""appsync-put-item-unmet-condition-rejected-unless-stored-item-already-matches."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-put-item-unmet-condition-rejected-unless-stored-item-already-matches"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

LABEL = [{"Key": "sim2real", "Value": CHECK}]
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

SDL = """
type Note {
  id: ID!
  body: String
  owner: String
}
type Query {
  peekNote(id: ID!): Note
}
type Mutation {
  claimNote(id: ID!, body: String!, owner: String!): Note
}
schema { query: Query mutation: Mutation }
"""

PEEK_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           consistentRead: true };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

# The write only proceeds when no item with this key exists yet.
CLAIM_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { id, body, owner } = ctx.args;
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id }),
    attributeValues: util.dynamodb.toMapValues({ body, owner }),
    condition: { expression: 'attribute_not_exists(#k)', expressionNames: { '#k': 'id' } },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

CLAIM = """mutation Claim($id: ID!, $body: String!, $owner: String!) {
  claimNote(id: $id, body: $body, owner: $owner) { id body owner }
}"""
PEEK = "query Peek($id: ID!) { peekNote(id: $id) { id body owner } }"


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


def _notes_table(ctx, ddb):
    name = ctx.unique_name("sim2real-xsvc-notes-")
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


def _service_role(ctx, iam, table_arn):
    name = ctx.unique_name("sim2real-xsvc-notes-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
        "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="notes", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="notes"),
                         "NoSuchEntity"))
    return arn


def _exists(appsync, api_id) -> bool:
    try:
        appsync.get_graphql_api(apiId=api_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return False
        raise
    return True


def _graphql_api(ctx, appsync):
    made = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-notes-api-"),
                                      authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = made["graphqlApi"]["apiId"]

    def drop() -> None:
        appsync.delete_graphql_api(apiId=api_id)
        _until(ctx, lambda: _exists(appsync, api_id), lambda e: not e, "API deletion", 60.0)

    ctx.on_cleanup(_gone(drop, "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended in {state!r}, expected 'SUCCESS'"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    return api_id, made["graphqlApi"]["uris"]["GRAPHQL"], key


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


def _post(ctx, url, key, query, variables):
    """One GraphQL operation sent with the API key; the decoded response body."""
    payload = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})

    def send():
        try:
            with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise AssertionError(f"GraphQL POST answered HTTP {exc.code}: {exc.read()[:300]!r}")

    return _past_role_propagation(ctx, send)


def _claim(ctx, url, key, note_id, body, owner):
    out = _post(ctx, url, key, CLAIM, {"id": note_id, "body": body, "owner": owner})
    return out.get("errors"), (out.get("data") or {}).get("claimNote")


def _row(ddb, table, note_id):
    return ddb.get_item(TableName=table, Key={"id": {"S": note_id}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutItem whose attribute_not_exists condition is unmet is refused and leaves the item as it
    was, while repeating the write that is already stored is answered as a success.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table, table_arn = _notes_table(ctx, ddb)
    role_arn = _service_role(ctx, iam, table_arn)
    api_id, published, key = _graphql_api(ctx, appsync)
    source = ctx.unique_name("notes_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for type_name, field, code in (("Query", "peekNote", PEEK_CODE),
                                   ("Mutation", "claimNote", CLAIM_CODE)):
        appsync.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                                dataSourceName=source, runtime=JS, code=code)
    url = ctx.endpoint_url(published)

    # A read of an absent key answers null once the new role is usable; poll until it answers.
    _until(ctx, lambda: _post(ctx, url, key, PEEK, {"id": "nothing-here"}),
           lambda out: "errors" not in out and out.get("data") == {"peekNote": None},
           "the first read through the new role")

    errors, got = _claim(ctx, url, key, "note-1", "first", "ana")
    assert errors is None and got == {"id": "note-1", "body": "first", "owner": "ana"}, (
        f"the first claim of an absent key gave data={got!r} errors={errors!r}"
    )

    errors, got = _claim(ctx, url, key, "note-1", "second", "ben")
    assert got is None and errors, f"a claim of an existing key was accepted: data={got!r}"
    refusal = (errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0])
    assert refusal == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"a claim of an existing key was refused as {refusal!r}"
    )
    row = _row(ddb, table, "note-1")
    assert row == {"id": {"S": "note-1"}, "body": {"S": "first"}, "owner": {"S": "ana"}}, (
        f"the refused claim changed the stored item to {row!r}"
    )

    errors, got = _claim(ctx, url, key, "note-1", "first", "ana")
    assert errors is None and got == {"id": "note-1", "body": "first", "owner": "ana"}, (
        f"repeating the stored write gave data={got!r} errors={errors!r}, expected a success"
    )

    errors, got = _claim(ctx, url, key, "note-2", "second", "ben")
    assert errors is None and got == {"id": "note-2", "body": "second", "owner": "ben"}, (
        f"the refused values on an absent key gave data={got!r} errors={errors!r}"
    )
    row = _row(ddb, table, "note-2")
    assert row == {"id": {"S": "note-2"}, "body": {"S": "second"}, "owner": {"S": "ben"}}, (
        f"the claim of the absent key stored {row!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
