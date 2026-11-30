"""appsync-vtl-update-item-unmet-condition-rejected-and-item-unchanged."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-update-item-unmet-condition-rejected-and-item-unchanged"
GROUP = "dynamodb-conditions"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Order { pk: ID! stage: String rev: Int }
type Query { ping: String }
type Mutation { advance(pk: ID!, stage: String!, seenRev: Int!): Order }
schema { query: Query mutation: Mutation }
"""

_REQUEST = """
{
  "version": "2017-02-28",
  "operation": "UpdateItem",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "update": {
    "expression": "SET #s = :stage ADD rev :one",
    "expressionNames": { "#s": "stage" },
    "expressionValues": {
      ":stage": $util.dynamodb.toDynamoDBJson($ctx.args.stage),
      ":one": { "N": "1" }
    }
  },
  "condition": {
    "expression": "rev = :seen",
    "expressionValues": { ":seen": $util.dynamodb.toDynamoDBJson($ctx.args.seenRev) }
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
    "mutation A($k: ID!, $s: String!, $r: Int!) "
    "{ advance(pk: $k, stage: $s, seenRev: $r) { pk stage rev } }"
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


def _refusal(body: dict) -> tuple:
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    assert body.get("data") == {"advance": None}, f"a refused update returned data {body.get('data')!r}"
    # A DynamoDB-originated message may end with a per-request "(Service: ...)" suffix.
    return errors[0].get("errorType"), str(errors[0].get("message", "")).partition(" (Service: ")[0]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL UpdateItem resolver whose condition does not hold is refused with the conditional-check
    error and leaves the DynamoDB item as it was; the condition on the current revision applies it,
    after which the old revision is refused in turn.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-orders-")
    role = ctx.unique_name("sim2real-xsvc-updrole-")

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
        PolicyName="update-and-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:UpdateItem", "dynamodb:GetItem"],
                           "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="update-and-read"), "NoSuchEntity"
    ))

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    original = {"pk": {"S": "order-1"}, "stage": {"S": "pending"}, "rev": {"N": "3"}}
    ddb.put_item(TableName=table, Item=original)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-upd-"),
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
        name="orders_ds",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="advance",
        dataSourceName="orders_ds",
        requestMappingTemplate=_REQUEST,
        responseMappingTemplate=_RESPONSE,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    expected = ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed")

    stale = _call_once_role_usable(ctx, url, key, {"k": "order-1", "s": "shipped", "r": 2})
    got = _refusal(stale)
    assert got == expected, f"an update conditioned on a stale revision: expected {expected!r}, got {got!r}"
    kept = _stored(ddb, table, "order-1")
    assert kept == original, f"the refused update changed the item to {kept!r}"

    ok = _call(ctx, url, key, {"k": "order-1", "s": "shipped", "r": 3})
    assert not ok.get("errors"), f"the update on the current revision was refused: {ok.get('errors')!r}"
    assert ok["data"]["advance"] == {"pk": "order-1", "stage": "shipped", "rev": 4}, (
        f"the applied update returned {ok['data']['advance']!r}"
    )
    applied = _stored(ddb, table, "order-1")
    want = {"pk": {"S": "order-1"}, "stage": {"S": "shipped"}, "rev": {"N": "4"}}
    assert applied == want, f"after the applied update DynamoDB holds {applied!r}"

    replay = _call(ctx, url, key, {"k": "order-1", "s": "returned", "r": 3})
    got = _refusal(replay)
    assert got == expected, f"replaying the consumed revision: expected {expected!r}, got {got!r}"
    final = _stored(ddb, table, "order-1")
    assert final == want, f"the replayed update changed the item to {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
