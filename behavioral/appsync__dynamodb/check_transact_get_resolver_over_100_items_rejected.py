"""transact-get-resolver-over-100-items-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-get-resolver-over-100-items-rejected"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { readMany(skus: [String!]!): AWSJSON }
schema { query: Query }
"""

# One transaction item per requested key, all on one table.
_RESOLVER = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const transactItems = ctx.args.skus.map((sku) => ({
    table: ctx.env.SHELF,
    key: util.dynamodb.toMapValues({ sku }),
  }));
  return { operation: 'TransactGetItems', transactItems };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.items;
}
"""

_OPERATION = "query R($s: [String!]!) { readMany(skus: $s) }"


def _ignoring(undo, *gone):
    """A cleanup running ``undo``; only the named not-found codes mean it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx, cap):
    """Seconds a wait may take: ``cap``, held under the runner's remaining time, floor 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _until(ctx, probe, ready, label, cap=120.0):
    """Call ``probe`` until ``ready`` holds for its value; raise with the last value otherwise."""
    stop = time.monotonic() + _budget(ctx, cap)
    while True:
        seen = probe()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not settle; last read {seen!r}")
        time.sleep(2)


def _remove_api(appsync, api_id):
    appsync.delete_graphql_api(apiId=api_id)


def _remove_table(ctx, ddb, name):
    ddb.delete_table(TableName=name)
    stop = time.monotonic() + _budget(ctx, 90.0)
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name} still present after its delete")
        time.sleep(2)


def _remove_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _role_not_ready(errors):
    """True while AppSync cannot yet use the data source's freshly created role."""
    if not errors:
        return False
    first = errors[0]
    kind, text = first.get("errorType", ""), first.get("message", "")
    return (kind == "Unauthorized" and "assume role" in text) or "security token" in text


def _graphql(ctx, url, api_key, variables):
    """POST the query once, repeating only while the data source's role propagates."""
    pause, answer = 1.0, None
    for _ in range(10):
        reply = requests.post(
            url, json={"query": _OPERATION, "variables": variables},
            headers={"x-api-key": api_key}, verify=ctx.http_verify, timeout=30,
        )
        assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]!r}"
        answer = reply.json()
        if not _role_not_ready(answer.get("errors")):
            return answer
        left = ctx.time_left()
        if left is not None and left < 30:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the data source role never became usable; last answer {answer!r}")


def _single_error(answer):
    """``(errorType, message)`` of the only GraphQL error, cut before its request details.

    A success raises.
    """
    errors = answer.get("errors")
    if not errors:
        raise AssertionError(f"expected the read to be refused, but it answered {answer!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactGetItems resolver reads 100 keys in request order, empty where no item exists, and
    one with 101 keys is refused whole, since DynamoDB's 100-item transaction limit applies.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactGetItems.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    shelf = ctx.unique_name("sim2real-xsvc-shelf-")
    shelf_arn = ddb.create_table(
        TableName=shelf,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=marker,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_ignoring(lambda: _remove_table(ctx, ddb, shelf), "ResourceNotFoundException"))
    _until(ctx, lambda: ddb.describe_table(TableName=shelf)["Table"]["TableStatus"],
           lambda s: s == "ACTIVE", f"table {shelf}")

    role = ctx.unique_name("sim2real-xsvc-shelf-reader-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
        Tags=marker,
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="read-shelf",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": shelf_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-shelf-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignoring(lambda: _remove_api(appsync, api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    status = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables={"SHELF": shelf})
    appsync.create_data_source(
        apiId=api_id, name="shelf", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": shelf, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="readMany", dataSourceName="shelf",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_RESOLVER,
    )
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    prefix = ctx.unique_name("crate")
    stocked = {0: 3, 57: 11, 99: 5}
    for slot, qty in stocked.items():
        ddb.put_item(TableName=shelf, Item={"sku": {"S": f"{prefix}-{slot}"}, "qty": {"N": str(qty)}})

    full = _graphql(ctx, url, api_key, {"s": [f"{prefix}-{i}" for i in range(100)]})
    assert not full.get("errors"), f"a 100-key transaction was refused: {full!r}"
    items = json.loads(full["data"]["readMany"])
    assert len(items) == 100, f"a 100-key transaction answered {len(items)} slots"
    for slot, qty in stocked.items():
        assert items[slot] == {"sku": f"{prefix}-{slot}", "qty": qty}, (
            f"slot {slot} answered {items[slot]!r}, expected sku {prefix}-{slot} with qty {qty}"
        )
    # A key with no stored item keeps its slot, answered as an empty object.
    filled = [(i, item) for i, item in enumerate(items) if i not in stocked and item != {}]
    assert filled == [], f"slots with no stored item were not empty: {filled!r}"

    over = _graphql(ctx, url, api_key, {"s": [f"{prefix}-{i}" for i in range(101)]})
    assert over.get("data", {}).get("readMany") is None, f"a 101-key transaction returned data: {over!r}"
    assert _single_error(over) == (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    ), (
        f"a 101-key transaction answered {over!r}"
    )

    again = _graphql(ctx, url, api_key, {"s": [f"{prefix}-{i}" for i in range(100)]})
    assert not again.get("errors"), f"the 100-key transaction was refused after the refusal: {again!r}"
    assert json.loads(again["data"]["readMany"])[57] == {"sku": f"{prefix}-57", "qty": 11}, (
        f"the repeated 100-key transaction answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
