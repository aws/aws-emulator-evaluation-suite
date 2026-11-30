"""appsync-js-prepend-helper-onto-string-attribute-rejected."""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-prepend-helper-onto-string-attribute-rejected"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_DDB_TRAILER = re.compile(
    r" \(Service: DynamoDb, Status Code: 400, Request ID: [A-Z0-9]{52}\)"
    r"( \(SDK Attempt Count: \d+\))?"
)

_SDL = """
type Playlist { id: ID! tracks: [String] }
type Query { playlist(id: ID!): Playlist }
type Mutation { pushFront(id: ID!, tracks: [String!]!): Playlist }
schema { query: Query mutation: Mutation }
"""

_READ_CODE = """
import { util } from '@aws-appsync/utils';
import { get } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return get({ key: { id: ctx.args.id }, consistentRead: true });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_PUSH_CODE = """
import { util } from '@aws-appsync/utils';
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({ key: { id: ctx.args.id }, update: { tracks: operations.prepend(ctx.args.tracks) } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_PUSH = "mutation Push($id: ID!, $t: [String!]!) { pushFront(id: $id, tracks: $t) { id tracks } }"
_PLAYLIST = "query Playlist($id: ID!) { playlist(id: $id) { id tracks } }"


def _undo(fn, *gone_codes):
    """A teardown that raises unless ``fn`` succeeds or reports the resource already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _post(ctx, url: str, api_key: str, document: str, variables: dict) -> dict:
    """One GraphQL POST to the API's published endpoint; returns the decoded body."""
    routed, extra = ctx.endpoint_route(url)
    request = urllib.request.Request(
        routed,
        method="POST",
        data=json.dumps({"query": document, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": api_key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode()
    assert status == 200, f"GraphQL endpoint answered HTTP {status}: {text[:400]!r}"
    return json.loads(text)


def _first_read(ctx, url, api_key, document, variables) -> dict:
    """Retry a read while the data source role is not yet assumable (IAM propagation)."""
    for attempt in range(8):
        body = _post(ctx, url, api_key, document, variables)
        errors = body.get("errors") or []
        if not (errors and errors[0].get("errorType") == "Unauthorized"):
            return body
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the data source role never became assumable: {body!r}")


def _refusal(body: dict, field: str):
    """The single GraphQL error of a refused mutation: its type and the DynamoDB reason it states,
    after proving the trailer names a well-formed DynamoDB request id."""
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {body!r}"
    assert (body.get("data") or {}).get(field) is None, f"refused field carried data: {body!r}"
    message = errors[0].get("message") or ""
    reason, marker, rest = message.partition(" (Service: ")
    assert marker and _DDB_TRAILER.fullmatch(marker + rest), (
        f"the error message lacks a DynamoDB status and request-id trailer: {message!r}"
    )
    return errors[0].get("errorType"), reason


def _strings(values) -> dict:
    return {"L": [{"S": v} for v in values]}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The APPSYNC_JS prepend(value) helper puts the given values, in order, ahead of a stored
    list, and DynamoDB refuses it on a string attribute and leaves that item unchanged.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-playlists-")
    role = ctx.unique_name("sim2real-xsvc-playlists-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    iam.put_role_policy(RoleName=role, PolicyName="playlist-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"],
            "Resource": table_arn}]}))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-playlists-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    for _ in range(25):
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED"):
            break
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema did not build: {state!r}"
    appsync.create_data_source(
        apiId=api_id, name="playlists", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="playlist",
                            dataSourceName="playlists", runtime=_RUNTIME, code=_READ_CODE)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="pushFront",
                            dataSourceName="playlists", runtime=_RUNTIME, code=_PUSH_CODE)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    listed, flat = "listed", "flat"
    ddb.put_item(TableName=table, Item={"id": {"S": listed}, "tracks": _strings(["m", "n"])})
    flat_seed = {"id": {"S": flat}, "tracks": {"S": "m"}}
    ddb.put_item(TableName=table, Item=flat_seed)

    seen = _first_read(ctx, url, api_key, _PLAYLIST, {"id": listed})
    assert seen.get("data", {}).get("playlist") == {"id": listed, "tracks": ["m", "n"]}, (
        f"the seeded playlist did not read back through the resolver: {seen!r}"
    )

    # Positive control: each call lands ahead of what is stored, keeping its own order.
    first = _post(ctx, url, api_key, _PUSH, {"id": listed, "t": ["k"]})
    assert first == {"data": {"pushFront": {"id": listed, "tracks": ["k", "m", "n"]}}}, (
        f"prepend(['k']) onto [m, n] should give [k, m, n]: {first!r}"
    )
    second = _post(ctx, url, api_key, _PUSH, {"id": listed, "t": ["h", "j"]})
    expected = ["h", "j", "k", "m", "n"]
    assert second == {"data": {"pushFront": {"id": listed, "tracks": expected}}}, (
        f"prepend(['h', 'j']) onto [k, m, n] should give {expected!r}: {second!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"id": {"S": listed}}, ConsistentRead=True)["Item"]
    assert stored == {"id": {"S": listed}, "tracks": _strings(expected)}, (
        f"DynamoDB should hold the list {expected!r}: {stored!r}"
    )

    # The one broken thing: the attribute holds a string, not a list.
    refused = _post(ctx, url, api_key, _PUSH, {"id": flat, "t": ["k"]})
    error_type, reason = _refusal(refused, "pushFront")
    assert (error_type, reason) == (
        "DynamoDB:DynamoDbException",
        "An operand in the update expression has an incorrect data type",
    ), f"prepending onto a string attribute gave {error_type!r}: {reason!r}"
    untouched = ddb.get_item(TableName=table, Key={"id": {"S": flat}}, ConsistentRead=True)["Item"]
    assert untouched == flat_seed, f"the refused prepend changed the item: {untouched!r}"

    # Restore: once the attribute is a list, the identical call succeeds.
    ddb.update_item(TableName=table, Key={"id": {"S": flat}}, UpdateExpression="SET tracks = :l",
                    ExpressionAttributeValues={":l": _strings(["m"])})
    again = _post(ctx, url, api_key, _PUSH, {"id": flat, "t": ["k"]})
    assert again == {"data": {"pushFront": {"id": flat, "tracks": ["k", "m"]}}}, (
        f"prepend(['k']) onto [m] should give [k, m]: {again!r}"
    )
    final = ddb.get_item(TableName=table, Key={"id": {"S": flat}}, ConsistentRead=True)["Item"]
    assert final == {"id": {"S": flat}, "tracks": _strings(["k", "m"])}, (
        f"DynamoDB should hold [k, m] after the restored prepend: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
