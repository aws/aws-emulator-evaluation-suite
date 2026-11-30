"""appsync-vtl-put-item-attribute-not-exists-on-taken-key-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-put-item-attribute-not-exists-on-taken-key-rejected"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Seat { id: ID! holder: String }
type Query { ping: String }
type Mutation { reserve(id: ID!, holder: String!): Seat }
schema { query: Query mutation: Mutation }
"""

_RESERVE = "mutation S($id: ID!, $h: String!) { reserve(id: $id, holder: $h) { id holder } }"

_REQUEST_TEMPLATE = """{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "attributeValues": { "holder": $util.dynamodb.toDynamoDBJson($ctx.args.holder) },
  "condition": { "expression": "attribute_not_exists(id)" }
}"""

_RESPONSE_TEMPLATE = "$util.toJson($ctx.result)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _limit(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, inside the runner's remaining time, never under 5."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _remove_table(ctx, ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    stop = time.monotonic() + _limit(ctx, 120.0)
    while time.monotonic() < stop:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name} was not gone after its delete")


def _remove_role(iam, name: str) -> None:
    for step in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="seat-writes"),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _await_schema(ctx, appsync, api_id: str) -> None:
    stop = time.monotonic() + _limit(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        if status["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {status.get('details')!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"schema creation still {status['status']!r} at the deadline")
        time.sleep(2)


def _role_lag(errors: list) -> bool:
    """Whether the errors only say the new service role cannot be assumed or used yet."""
    for err in errors:
        kind, text = err.get("errorType", ""), err.get("message", "")
        if kind == "Unauthorized" and text.startswith("Unable to assume role"):
            return True
        if kind == "DynamoDB:DynamoDbException" and (
            text.startswith("The security token included in the request is invalid")
            or "is not authorized to perform" in text
        ):
            return True
    return False


def _reserve(ctx, url: str, api_key: str, seat: str, holder: str) -> dict:
    target, extra = ctx.endpoint_route(url)
    answer = requests.post(
        target,
        json={"query": _RESERVE, "variables": {"id": seat, "h": holder}},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert answer.status_code == 200, f"GraphQL answered HTTP {answer.status_code}: {answer.text[:300]}"
    return answer.json()


def _reserve_role_ready(ctx, url: str, api_key: str, seat: str, holder: str) -> dict:
    """A mutation, repeated only while the new service role is not yet usable."""
    wait = 2.0
    stop = time.monotonic() + _limit(ctx, 90.0)
    for _ in range(9):
        body = _reserve(ctx, url, api_key, seat, holder)
        if not _role_lag(body.get("errors") or []) or time.monotonic() > stop:
            return body
        time.sleep(wait)
        wait = min(wait * 2, 15.0)
    return body


def _stored(ddb, table: str, seat: str):
    return ddb.get_item(TableName=table, Key={"id": {"S": seat}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A PutItem mapping template conditioned on attribute_not_exists(id) is refused for a taken key
    and keeps the stored item, yet succeeds for a free key or one that already holds the same item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-seat-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ctx, ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-seat-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role))
    # GetItem lets the resolver read the current item when the condition fails.
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"], "Resource": table_arn}
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="seat-writes", PolicyDocument=json.dumps(grant))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-seat-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _await_schema(ctx, appsync, api_id)

    source = "seats_" + ctx.unique_name("ds").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="reserve",
        dataSourceName=source,
        requestMappingTemplate=_REQUEST_TEMPLATE,
        responseMappingTemplate=_RESPONSE_TEMPLATE,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="reserve"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real seat")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"))
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    taken = _reserve_role_ready(ctx, url, api_key, "row4-seat12", "mira")
    assert "errors" not in taken, f"reserving a free seat failed: {taken.get('errors')!r}"
    assert taken["data"]["reserve"] == {"id": "row4-seat12", "holder": "mira"}, f"got {taken['data']!r}"
    first = {"id": {"S": "row4-seat12"}, "holder": {"S": "mira"}}
    assert _stored(ddb, table, "row4-seat12") == first, "the first reservation was not stored as sent"

    clash = _reserve_role_ready(ctx, url, api_key, "row4-seat12", "omar")
    assert clash.get("data") == {"reserve": None}, f"the refused put returned data {clash!r}"
    errors = clash.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {clash!r}"
    # The DynamoDB message carries a per-request "(Service: ..., Request ID: ...)" tail.
    got = (errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0])
    assert got == ("DynamoDB:ConditionalCheckFailedException", "The conditional request failed"), (
        f"a put onto a taken key answered {got!r}"
    )
    assert _stored(ddb, table, "row4-seat12") == first, "the refused put overwrote the stored item"

    same = _reserve_role_ready(ctx, url, api_key, "row4-seat12", "mira")
    assert "errors" not in same, f"re-sending the stored item was refused: {same.get('errors')!r}"
    assert same["data"]["reserve"] == {"id": "row4-seat12", "holder": "mira"}, f"got {same['data']!r}"

    free = _reserve_role_ready(ctx, url, api_key, "row4-seat13", "omar")
    assert "errors" not in free, f"reserving a different free seat failed: {free.get('errors')!r}"
    assert _stored(ddb, table, "row4-seat13") == {"id": {"S": "row4-seat13"}, "holder": {"S": "omar"}}, (
        "the put onto a free key was not stored as sent"
    )
    assert _stored(ddb, table, "row4-seat12") == first, "the stored item changed after the free put"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
