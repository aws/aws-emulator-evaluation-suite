"""vtl-update-condition-on-stale-expected-version-rejected-item-unchanged."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-update-condition-on-stale-expected-version-rejected-item-unchanged"
GROUP = "conditional-writes"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Note { id: ID! body: String version: Int }
type Query { ping: String }
type Mutation { editNote(id: ID!, body: String!, expectedVersion: Int!): Note }
schema { query: Query mutation: Mutation }
"""

# The write sets the body and bumps the version, but only while the stored version equals the
# version the client says it last read.
REQUEST = """{
  "version": "2017-02-28",
  "operation": "UpdateItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "update": {
    "expression": "SET #b = :body ADD #v :step",
    "expressionNames": { "#b": "body", "#v": "version" },
    "expressionValues": {
      ":body": $util.dynamodb.toDynamoDBJson($ctx.args.body),
      ":step": { "N": 1 }
    }
  },
  "condition": {
    "expression": "#v = :seen",
    "expressionNames": { "#v": "version" },
    "expressionValues": { ":seen": $util.dynamodb.toDynamoDBJson($ctx.args.expectedVersion) }
  }
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

MUTATION = (
    "mutation E($id: ID!, $b: String!, $v: Int!) "
    "{ editNote(id: $id, body: $b, expectedVersion: $v) { id body version } }"
)


def _unless_gone(undo, *codes: str):
    """Cleanup that returns only on the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _left(ctx, margin: float = 30.0) -> float:
    remaining = ctx.time_left()
    return max(10.0, (remaining if remaining is not None else 300.0) - margin)


def _table_gone(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(3, int(_left(ctx, 5.0) // 2))}
    )


def _role_gone(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _edit(ctx, url: str, key: str, variables: dict) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": MUTATION, "variables": variables},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.json()


def _edit_when_role_ready(ctx, url: str, key: str, variables: dict) -> dict:
    """The first edit, resent only while the new service role is not assumable yet."""
    stop = time.monotonic() + min(120.0, _left(ctx))
    answer: dict = {}
    for attempt in range(8):
        answer = _edit(ctx, url, key, variables)
        text = json.dumps(answer.get("errors") or []).lower()
        if "assume" not in text and "not authorized" not in text:
            return answer
        if time.monotonic() > stop:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return answer


def _stored(ddb, table: str, note_id: str):
    return ddb.get_item(TableName=table, Key={"id": {"S": note_id}}, ConsistentRead=True).get("Item")


def _headline(message: str) -> str:
    """The message without the trailing per-call part that names the DynamoDB request id."""
    at = message.find(" (Service:")
    return message[:at] if at >= 0 else message


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An UpdateItem resolver conditioned on version = expectedVersion applies an edit made against
    the stored version and refuses one made against an older version, leaving the item as it was.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-updateitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-occ-")
    role = ctx.unique_name("sim2real-xsvc-occ-role-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: _role_gone(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _table_gone(ctx, ddb, table))
    iam.put_role_policy(
        RoleName=role, PolicyName="note-updates",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:UpdateItem"], "Resource": table_arn}]}),
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    note_id = ctx.unique_name("note-")
    ddb.put_item(TableName=table, Item={
        "id": {"S": note_id}, "body": {"S": "draft"}, "version": {"N": "1"},
    })

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-occ-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = time.monotonic() + min(120.0, _left(ctx))
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < stop, f"schema creation did not finish: {state!r}"
        time.sleep(1.0)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {state!r}"

    appsync.create_data_source(
        apiId=api_id, name="notes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="editNote", dataSourceName="notes",
        requestMappingTemplate=REQUEST, responseMappingTemplate=RESPONSE,
    )
    url = api["uris"]["GRAPHQL"]

    first = _edit_when_role_ready(ctx, url, key, {"id": note_id, "b": "first", "v": 1})
    assert "errors" not in first, f"an edit against the stored version failed: {first.get('errors')!r}"
    assert first["data"]["editNote"] == {"id": note_id, "body": "first", "version": 2}, (
        f"the matching edit returned {first['data']!r}"
    )
    after_first = _stored(ddb, table, note_id)
    assert after_first == {"id": {"S": note_id}, "body": {"S": "first"}, "version": {"N": "2"}}, (
        f"after the matching edit DynamoDB holds {after_first!r}"
    )

    stale = _edit(ctx, url, key, {"id": note_id, "b": "stale", "v": 1})
    errors = stale.get("errors") or []
    assert stale.get("data") == {"editNote": None}, f"the stale edit returned data {stale!r}"
    assert len(errors) == 1, f"expected one GraphQL error for the stale edit, got {errors!r}"
    got = (errors[0].get("errorType"), _headline(errors[0].get("message", "")))
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"an edit against version 1 of a version-2 item was answered with {got!r}"
    )
    unchanged = _stored(ddb, table, note_id)
    assert unchanged == after_first, f"the refused edit changed the item to {unchanged!r}"

    second = _edit(ctx, url, key, {"id": note_id, "b": "second", "v": 2})
    assert "errors" not in second, f"an edit against the current version failed: {second.get('errors')!r}"
    assert second["data"]["editNote"] == {"id": note_id, "body": "second", "version": 3}, (
        f"the retried edit returned {second['data']!r}"
    )
    final = _stored(ddb, table, note_id)
    assert final == {"id": {"S": note_id}, "body": {"S": "second"}, "version": {"N": "3"}}, (
        f"after the retried edit DynamoDB holds {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
