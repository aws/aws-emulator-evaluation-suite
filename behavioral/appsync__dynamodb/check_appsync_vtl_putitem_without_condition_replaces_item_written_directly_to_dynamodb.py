"""appsync-vtl-putitem-without-condition-replaces-item-written-directly-to-dynamodb."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-putitem-without-condition-replaces-item-written-directly-to-dynamodb"
GROUP = "dynamodb-overwrite"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Note { pk: ID! heading: String state: String pages: Int }
type Query { ping: String }
type Mutation { store(pk: ID!, heading: String!): Note }
schema { query: Query mutation: Mutation }
"""

_REQUEST = """
{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "attributeValues": {
    "heading": $util.dynamodb.toDynamoDBJson($ctx.args.heading),
    "state": { "S": "published" }
  }
}
"""

_RESPONSE = """
#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)
"""

_MUTATION = "mutation S($k: ID!, $h: String!) { store(pk: $k, heading: $h) { pk heading state pages } }"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float) -> float:
    return max(10.0, min(cap, (ctx.time_left() or 300.0) - 60.0))


def _stored(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _call(ctx, url: str, key: str, variables: dict) -> dict:
    resp = requests.post(
        url,
        json={"query": _MUTATION, "variables": variables},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]}"
    return resp.json()


def _call_once_role_usable(ctx, url: str, key: str, variables: dict) -> dict:
    """Retry while the data source's new role is not yet usable; nothing is written until it is."""
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    delay = 2.0
    for _ in range(8):
        body = _call(ctx, url, key, variables)
        kinds = [str(e.get("errorType")) for e in body.get("errors") or []]
        if not any("AccessDenied" in k or "Unauthorized" in k for k in kinds):
            return body
        if time.monotonic() + delay > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the data source role never became usable: {body.get('errors')!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL PutItem resolver with no condition replaces an item another writer stored in DynamoDB:
    the item afterwards holds only the key and the resolver's attributes, and no other key changes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-putitem.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-notes-")
    role = ctx.unique_name("sim2real-xsvc-putrole-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))

    iam.put_role_policy(
        RoleName=role,
        PolicyName="put-only",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-only"), "NoSuchEntity"))

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    seeded = {
        "pk": {"S": "note-1"},
        "heading": {"S": "draft"},
        "pages": {"N": "12"},
        "labels": {"SS": ["blue", "green"]},
        "meta": {"M": {"origin": {"S": "import"}}},
    }
    neighbour = {"pk": {"S": "note-2"}, "heading": {"S": "untouched"}, "pages": {"N": "3"}}
    ddb.put_item(TableName=table, Item=seeded)
    ddb.put_item(TableName=table, Item=neighbour)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-put-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            break
        if status["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {status.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema creation still {status['status']!r} at the deadline")
        time.sleep(1)

    appsync.create_data_source(
        apiId=api_id,
        name="notes_ds",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="store",
        dataSourceName="notes_ds",
        requestMappingTemplate=_REQUEST,
        responseMappingTemplate=_RESPONSE,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    body = _call_once_role_usable(ctx, url, key, {"k": "note-1", "h": "final"})
    assert not body.get("errors"), f"the unconditional put was refused: {body.get('errors')!r}"
    returned = body["data"]["store"]
    assert returned == {"pk": "note-1", "heading": "final", "state": "published", "pages": None}, (
        f"the resolver returned {returned!r}; the seeded pages attribute must not survive the put"
    )

    stored = _stored(ddb, table, "note-1")
    want = {"pk": {"S": "note-1"}, "heading": {"S": "final"}, "state": {"S": "published"}}
    assert stored == want, f"DynamoDB holds {stored!r} after the put, expected exactly {want!r}"

    fresh = _call(ctx, url, key, {"k": "note-3", "h": "new"})
    assert not fresh.get("errors"), f"a put on an absent key was refused: {fresh.get('errors')!r}"
    created = _stored(ddb, table, "note-3")
    assert created == {"pk": {"S": "note-3"}, "heading": {"S": "new"}, "state": {"S": "published"}}, (
        f"a put on an absent key stored {created!r}"
    )

    other = _stored(ddb, table, "note-2")
    assert other == neighbour, f"an item under another key changed to {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
