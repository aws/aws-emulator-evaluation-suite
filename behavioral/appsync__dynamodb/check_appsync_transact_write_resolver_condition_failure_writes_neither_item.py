"""appsync-transact-write-resolver-condition-failure-writes-neither-item."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-write-resolver-condition-failure-writes-neither-item"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SDL = (
    "type Query {\n  health: String\n}\n"
    "type Mutation {\n  writePair(first: ID!, second: ID!, label: String!): Int\n}\n"
    "schema { query: Query mutation: Mutation }\n"
)
_MUTATION = (
    "mutation W($a: ID!, $b: ID!, $l: String!) { writePair(first: $a, second: $b, label: $l) }"
)
_RESOLVER = """import { util } from '@aws-appsync/utils';

function put(id, label) {
  return {
    table: '__TABLE__',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk: id }),
    attributeValues: util.dynamodb.toMapValues({ label: label }),
    condition: { expression: 'attribute_not_exists(pk)' },
  };
}

export function request(ctx) {
  return {
    operation: 'TransactWriteItems',
    transactItems: [put(ctx.args.first, ctx.args.label), put(ctx.args.second, ctx.args.label)],
  };
}

export function response(ctx) {
  if (ctx.error) {
    const found = ctx.result && ctx.result.cancellationReasons;
    const reasons = (found || []).map((r) => r.type);
    util.error(ctx.error.message, ctx.error.type, null, { reasons: reasons });
  }
  return ctx.result.keys.length;
}
"""
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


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


def _delete_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_role(iam, name: str) -> None:
    iam.delete_role_policy(RoleName=name, PolicyName="table-writes")
    iam.delete_role(RoleName=name)


def _wait_schema(appsync, api_id: str) -> None:
    """Poll the schema build to its terminal status; a failed build fails the check."""
    deadline = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        if status["status"] == "FAILED":
            raise AssertionError(f"schema build failed: {status.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema build still {status['status']!r} after 120 s")
        time.sleep(2)


def _graphql_uri(uris: dict) -> str:
    """The GraphQL address the API published; requests reach it through ``ctx.endpoint_route``."""
    if "GRAPHQL" not in uris:
        raise AssertionError(f"the API published no GRAPHQL address: {sorted(uris)!r}")
    return uris["GRAPHQL"]


def _mutate(ctx, url: str, key: str, first: str, second: str, label: str) -> dict:
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": _MUTATION, "variables": {"a": first, "b": second, "l": label}},
        headers={"x-api-key": key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"the GraphQL endpoint answered {resp.status_code}: {resp.text[:300]}"
    return resp.json()


def _first_write(ctx, url: str, key: str, first: str, second: str, label: str) -> dict:
    """The first mutation, retried while the new service role is not yet usable by AppSync."""
    delay = 2.0
    for _ in range(8):
        body = _mutate(ctx, url, key, first, second, label)
        errors = body.get("errors") or []
        if not any(e.get("errorType") == "Unauthorized" for e in errors):
            return body
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    return body


def _item(ddb, table: str, pk: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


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
    """A TransactWriteItems resolver is all-or-nothing: when one item's condition fails the
    mutation reports the cancellation with per-item reasons and the other item is not written."""
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-txw-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-txw-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="table-writes",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-txw-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _wait_schema(appsync, api_id)

    source = ctx.unique_name("sim2real_txw_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
        )
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="writePair",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_RESOLVER.replace("__TABLE__", table),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="writePair"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id, description="sim2real transact")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException")
    )
    url = _graphql_uri(api["uris"])

    ok = _first_write(ctx, url, key, "alpha", "bravo", "first")
    assert "errors" not in ok, f"the control transaction reported errors: {ok.get('errors')!r}"
    assert ok["data"]["writePair"] == 2, f"the control transaction wrote {ok['data']!r}, expected 2 keys"
    for pk in ("alpha", "bravo"):
        item = _item(ddb, table, pk)
        assert item == {"pk": {"S": pk}, "label": {"S": "first"}}, f"item {pk!r} reads {item!r}"

    bad = _mutate(ctx, url, key, "charlie", "alpha", "second")
    assert bad["data"] == {"writePair": None}, f"the cancelled mutation returned data {bad['data']!r}"
    errors = bad.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    # The message may end with a per-request suffix naming the DynamoDB call and its request id.
    headline = errors[0].get("message", "").partition(" (Service: ")[0]
    got = (errors[0].get("errorType"), headline)
    expected = (
        "DynamoDB:TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    )
    assert got == expected, f"the cancellation: expected {expected!r}, got {got!r}"
    reasons = (errors[0].get("errorInfo") or {}).get("reasons")
    assert reasons == ["None", "ConditionalCheckFailed"], (
        f"per-item cancellation reasons were {reasons!r}"
    )

    assert _item(ddb, table, "charlie") is None, "the item whose own condition held was still written"
    kept = _item(ddb, table, "alpha")
    assert kept == {"pk": {"S": "alpha"}, "label": {"S": "first"}}, (
        f"the conflicting item changed to {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
