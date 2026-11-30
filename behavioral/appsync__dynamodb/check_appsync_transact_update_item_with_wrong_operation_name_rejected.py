"""appsync-transact-update-item-with-wrong-operation-name-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-update-item-with-wrong-operation-name-rejected"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { relabel(id: ID!, note: ID!, label: String!, verb: String!): Int }
schema { query: Query mutation: Mutation }
"""

_DOC = (
    "mutation L($i: ID!, $n: ID!, $l: String!, $v: String!) "
    "{ relabel(id: $i, note: $n, label: $l, verb: $v) }"
)

# One transaction records a note and updates the target; verb is the update item's operation.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: '@TABLE@',
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ pk: ctx.args.note }),
        attributeValues: util.dynamodb.toMapValues({ wrote: ctx.args.label }),
      },
      {
        table: '@TABLE@',
        operation: ctx.args.verb,
        key: util.dynamodb.toMapValues({ pk: ctx.args.id }),
        update: {
          expression: 'SET #l = :l',
          expressionNames: { '#l': 'label' },
          expressionValues: util.dynamodb.toMapValues({ ':l': ctx.args.label }),
        },
      },
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.length;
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
    iam.delete_role_policy(RoleName=role, PolicyName="relabel-items")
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


def _relabel(ctx, url: str, api_key: str, note: str, label: str, verb: str) -> dict:
    reply = requests.post(
        ctx.endpoint_url(url),
        json={
            "query": _DOC,
            "variables": {"i": "target", "n": note, "l": label, "v": verb},
        },
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _first_relabel(ctx, url: str, api_key: str, note: str, label: str) -> dict:
    """The control mutation, repeated while AppSync cannot yet assume the new service role."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause = 2.0
    for _ in range(9):
        body = _relabel(ctx, url, api_key, note, label, "UpdateItem")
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
    """A TransactWriteItems update item's operation must be exactly UpdateItem: the DynamoDB API
    name Update fails the mutation and neither item changes, while UpdateItem commits both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-txop-")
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
    ddb.put_item(TableName=table, Item={"pk": {"S": "target"}, "label": {"S": "initial"}})

    role = ctx.unique_name("sim2real-xsvc-txop-")[:64]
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
        PolicyName="relabel-items",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem"],
                        "Resource": table_arn,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txop-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    source = "relabel_" + ctx.unique_name("s").replace("-", "_")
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
        fieldName="relabel",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("@TABLE@", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="relabel"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real relabel")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address, only {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    control = _first_relabel(ctx, url, api_key, "note-one", "second")
    assert "errors" not in control, f"the UpdateItem transaction reported errors: {control.get('errors')!r}"
    assert control["data"] == {"relabel": 2}, f"the UpdateItem transaction returned {control['data']!r}"
    target = _read(ddb, table, "target")
    assert target == {"pk": {"S": "target"}, "label": {"S": "second"}}, (
        f"after the UpdateItem transaction the target reads {target!r}"
    )

    refused = _relabel(ctx, url, api_key, "note-two", "third", "Update")
    assert refused.get("data") == {"relabel": None}, f"the misnamed update returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for operation 'Update', got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    expected = ("Code", "Unsupported element '$[transactItems][1][operation]'.")
    assert got == expected, f"operation 'Update': expected {expected!r}, got {got!r}"

    assert _read(ddb, table, "note-two") is None, "the refused transaction still wrote its note"
    target = _read(ddb, table, "target")
    assert target == {"pk": {"S": "target"}, "label": {"S": "second"}}, (
        f"the refused transaction changed the target to {target!r}"
    )

    retried = _relabel(ctx, url, api_key, "note-two", "third", "UpdateItem")
    assert "errors" not in retried, f"the same request as UpdateItem reported errors: {retried.get('errors')!r}"
    target = _read(ddb, table, "target")
    assert target == {"pk": {"S": "target"}, "label": {"S": "third"}}, (
        f"the UpdateItem retry left the target as {target!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
