"""appsync-vtl-putitem-failed-condition-matching-stored-item-returns-stored-item."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-putitem-failed-condition-matching-stored-item-returns-stored-item"
GROUP = "dynamodb-conditions"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Member { pk: ID! nick: String version: Int }
type Query { ping: String }
type Mutation { save(pk: ID!, nick: String!, version: Int!, seen: Int!): Member }
schema { query: Query mutation: Mutation }
"""

_REQUEST = """
{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "attributeValues": {
    "nick": $util.dynamodb.toDynamoDBJson($ctx.args.nick),
    "version": $util.dynamodb.toDynamoDBJson($ctx.args.version)
  },
  "condition": {
    "expression": "version = :seen",
    "expressionValues": { ":seen": $util.dynamodb.toDynamoDBJson($ctx.args.seen) },
    "equalsIgnore": [ "version" ]
  }
}
"""

_RESPONSE = """
#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)
"""

_MUTATION = (
    "mutation P($k: ID!, $n: String!, $v: Int!, $s: Int!) "
    "{ save(pk: $k, nick: $n, version: $v, seen: $s) { pk nick version } }"
)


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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """When a VTL PutItem's condition fails but the stored item equals the desired one outside
    equalsIgnore, the mutation succeeds with the stored item and DynamoDB is not written; a put that
    differs is refused with the conditional-check error, and a met condition replaces the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-members-")
    role = ctx.unique_name("sim2real-xsvc-eqrole-")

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
        PolicyName="put-and-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
                           "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-and-read"), "NoSuchEntity"
    ))

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    original = {"pk": {"S": "member-1"}, "nick": {"S": "ana"}, "version": {"N": "8"}}
    ddb.put_item(TableName=table, Item=original)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-eq-"),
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
        name="members_ds",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="save",
        dataSourceName="members_ds",
        requestMappingTemplate=_REQUEST,
        responseMappingTemplate=_RESPONSE,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    same = _call_once_role_usable(ctx, url, key, {"k": "member-1", "n": "ana", "v": 2, "s": 1})
    assert not same.get("errors"), (
        f"a failed condition whose stored item matches outside equalsIgnore was refused: {same.get('errors')!r}"
    )
    assert same["data"]["save"] == {"pk": "member-1", "nick": "ana", "version": 8}, (
        f"the mutation returned {same['data']['save']!r}, expected the stored item at version 8"
    )
    kept = _stored(ddb, table, "member-1")
    assert kept == original, f"a put whose condition failed still wrote {kept!r}"

    differs = _call(ctx, url, key, {"k": "member-1", "n": "bea", "v": 2, "s": 1})
    errors = differs.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for a differing put, got {errors!r}"
    assert differs.get("data") == {"save": None}, f"the refused put returned data {differs.get('data')!r}"
    # A DynamoDB-originated message may end with a per-request "(Service: ...)" suffix.
    got = (errors[0].get("errorType"), str(errors[0].get("message", "")).partition(" (Service: ")[0])
    expected = ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed")
    assert got == expected, f"a differing put under a failed condition: expected {expected!r}, got {got!r}"
    still = _stored(ddb, table, "member-1")
    assert still == original, f"the refused put changed the item to {still!r}"

    met = _call(ctx, url, key, {"k": "member-1", "n": "bea", "v": 9, "s": 8})
    assert not met.get("errors"), f"the put on the stored version was refused: {met.get('errors')!r}"
    assert met["data"]["save"] == {"pk": "member-1", "nick": "bea", "version": 9}, (
        f"the met-condition put returned {met['data']['save']!r}"
    )
    replaced = _stored(ddb, table, "member-1")
    want = {"pk": {"S": "member-1"}, "nick": {"S": "bea"}, "version": {"N": "9"}}
    assert replaced == want, f"after the met-condition put DynamoDB holds {replaced!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
