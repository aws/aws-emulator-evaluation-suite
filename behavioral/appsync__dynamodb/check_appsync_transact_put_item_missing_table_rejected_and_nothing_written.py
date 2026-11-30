"""appsync-transact-put-item-missing-table-rejected-and-nothing-written."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-put-item-missing-table-rejected-and-nothing-written"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { twin(left: ID!, right: ID!, omitTable: Boolean!): [String] }
schema { query: Query mutation: Mutation }
"""

_DOC = "mutation T($l: ID!, $r: ID!, $o: Boolean!) { twin(left: $l, right: $r, omitTable: $o) }"

# Two PutItem items in one transaction; omitTable drops the second item's destination table.
_CODE = """import { util } from '@aws-appsync/utils';

function write(id, side) {
  return {
    table: '@TABLE@',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk: id }),
    attributeValues: util.dynamodb.toMapValues({ side: side }),
  };
}

export function request(ctx) {
  const second = write(ctx.args.right, 'right');
  if (ctx.args.omitTable) {
    delete second.table;
  }
  return {
    operation: 'TransactWriteItems',
    transactItems: [write(ctx.args.left, 'left'), second],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.map((k) => k.pk);
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="twin-puts")
    iam.delete_role(RoleName=role)


def _schema_ready(ctx, appsync, api_id: str) -> None:
    """Wait for the schema build to finish; a FAILED build fails the check."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"schema did not build: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema build stuck at {state['status']!r}"
        time.sleep(2)


def _twin(ctx, url: str, api_key: str, left: str, right: str, omit_table: bool) -> dict:
    reply = requests.post(
        ctx.endpoint_url(url),
        json={"query": _DOC, "variables": {"l": left, "r": right, "o": omit_table}},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _first_twin(ctx, url: str, api_key: str, left: str, right: str) -> dict:
    """The control mutation, repeated while AppSync cannot yet assume the new service role."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause = 2.0
    for _ in range(9):
        body = _twin(ctx, url, api_key, left, right, False)
        kinds = [e.get("errorType") for e in body.get("errors") or []]
        if "Unauthorized" not in kinds or time.monotonic() > deadline:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _read(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems PutItem item must name its table: without one the mutation fails and
    neither item is written, while the same pair naming the table commits both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-txtbl-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-txtbl-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "appsync.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="twin-puts",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txtbl-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "twin_" + ctx.unique_name("s").replace("-", "_")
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
        fieldName="twin",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="twin"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real twin")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address, only {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    control = _first_twin(ctx, url, api_key, "l-ok", "r-ok")
    assert "errors" not in control, f"the pair naming its table reported errors: {control.get('errors')!r}"
    assert control["data"] == {"twin": ["l-ok", "r-ok"]}, f"the control pair returned {control['data']!r}"
    for pk, side in (("l-ok", "left"), ("r-ok", "right")):
        item = _read(ddb, table, pk)
        assert item == {"pk": {"S": pk}, "side": {"S": side}}, f"control item {pk!r} reads {item!r}"

    refused = _twin(ctx, url, api_key, "l-bad", "r-bad", True)
    assert refused.get("data") == {"twin": None}, f"the table-less mutation returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the table-less PutItem, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    expected = ("Code", "TransactPutItem requires a DynamoDB table to be provided.")
    assert got == expected, f"table-less PutItem: expected {expected!r}, got {got!r}"

    for pk in ("l-bad", "r-bad"):
        item = _read(ddb, table, pk)
        assert item is None, f"the refused transaction still wrote {pk!r}: {item!r}"

    retried = _twin(ctx, url, api_key, "l-bad", "r-bad", False)
    assert retried.get("data") == {"twin": ["l-bad", "r-bad"]}, (
        f"the same pair naming its table returned {retried!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
