"""appsync-js-increment-helper-on-absent-attribute-rejected."""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-increment-helper-on-absent-attribute-rejected"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_DDB_TRAILER = re.compile(
    r" \(Service: DynamoDb, Status Code: 400, Request ID: [A-Z0-9]{52}\)"
    r"( \(SDK Attempt Count: \d+\))?"
)

_SDL = """
type Counter { id: ID! hits: Int label: String }
type Query { counter(id: ID!): Counter }
type Mutation { bump(id: ID!, by: Int!): Counter }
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

_BUMP_CODE = """
import { util } from '@aws-appsync/utils';
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({ key: { id: ctx.args.id }, update: { hits: operations.increment(ctx.args.by) } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_BUMP = "mutation Bump($id: ID!, $by: Int!) { bump(id: $id, by: $by) { id hits label } }"
_COUNTER = "query Counter($id: ID!) { counter(id: $id) { id hits label } }"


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


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The APPSYNC_JS increment(amount) helper adds the amount to a stored number, and on an item
    without that attribute DynamoDB refuses the update and leaves the item as it was.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-counters-")
    role = ctx.unique_name("sim2real-xsvc-counters-role-")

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
    iam.put_role_policy(RoleName=role, PolicyName="counter-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"],
            "Resource": table_arn}]}))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-counters-"), authenticationType="API_KEY",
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
        apiId=api_id, name="counters", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="counter",
                            dataSourceName="counters", runtime=_RUNTIME, code=_READ_CODE)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="bump",
                            dataSourceName="counters", runtime=_RUNTIME, code=_BUMP_CODE)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    counted, blank = "counted", "blank"
    ddb.put_item(TableName=table, Item={"id": {"S": counted}, "hits": {"N": "5"},
                                        "label": {"S": "kept"}})
    blank_seed = {"id": {"S": blank}, "label": {"S": "kept"}}
    ddb.put_item(TableName=table, Item=blank_seed)

    seen = _first_read(ctx, url, api_key, _COUNTER, {"id": counted})
    assert seen.get("data", {}).get("counter") == {"id": counted, "hits": 5, "label": "kept"}, (
        f"the seeded counter did not read back through the resolver: {seen!r}"
    )

    # Positive control: the increment is relative to the stored number on every call.
    first = _post(ctx, url, api_key, _BUMP, {"id": counted, "by": 4})
    assert first == {"data": {"bump": {"id": counted, "hits": 9, "label": "kept"}}}, (
        f"increment(4) on hits=5 should return hits 9: {first!r}"
    )
    second = _post(ctx, url, api_key, _BUMP, {"id": counted, "by": 3})
    assert second == {"data": {"bump": {"id": counted, "hits": 12, "label": "kept"}}}, (
        f"increment(3) on hits=9 should return hits 12: {second!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"id": {"S": counted}}, ConsistentRead=True)["Item"]
    assert stored == {"id": {"S": counted}, "hits": {"N": "12"}, "label": {"S": "kept"}}, (
        f"DynamoDB should hold hits 12 after two increments: {stored!r}"
    )

    # The one broken thing: the item has no numeric attribute to add to.
    refused = _post(ctx, url, api_key, _BUMP, {"id": blank, "by": 4})
    error_type, reason = _refusal(refused, "bump")
    assert (error_type, reason) == (
        "DynamoDB:DynamoDbException",
        "The provided expression refers to an attribute that does not exist in the item",
    ), f"incrementing an absent attribute gave {error_type!r}: {reason!r}"
    untouched = ddb.get_item(TableName=table, Key={"id": {"S": blank}}, ConsistentRead=True)["Item"]
    assert untouched == blank_seed, f"the refused increment changed the item: {untouched!r}"

    # Restore: once the attribute holds a number, the identical call succeeds.
    ddb.update_item(TableName=table, Key={"id": {"S": blank}}, UpdateExpression="SET hits = :zero",
                    ExpressionAttributeValues={":zero": {"N": "0"}})
    again = _post(ctx, url, api_key, _BUMP, {"id": blank, "by": 4})
    assert again == {"data": {"bump": {"id": blank, "hits": 4, "label": "kept"}}}, (
        f"increment(4) on hits=0 should return hits 4: {again!r}"
    )
    final = ddb.get_item(TableName=table, Key={"id": {"S": blank}}, ConsistentRead=True)["Item"]
    assert final == {"id": {"S": blank}, "hits": {"N": "4"}, "label": {"S": "kept"}}, (
        f"DynamoDB should hold hits 4 after the restored increment: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
