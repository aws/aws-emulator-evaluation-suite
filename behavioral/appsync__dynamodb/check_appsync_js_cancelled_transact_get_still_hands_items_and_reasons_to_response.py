"""appsync-js-cancelled-transact-get-still-hands-items-and-reasons-to-response."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-cancelled-transact-get-still-hands-items-and-reasons-to-response"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { inspect(name: ID!, mistype: Boolean!): AWSJSON }
schema { query: Query }
"""

INSPECT = "query I($n: ID!, $m: Boolean!) { inspect(name: $n, mistype: $m) }"

# The response handler never raises: it reports what ctx.error and ctx.result held, so a
# cancelled transaction's result reaches the caller as data. mistype adds a second request item
# whose key is a number on a string-keyed table.
RESOLVER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const second = ctx.args.mistype ? 7 : 'never-written';
  return {
    operation: 'TransactGetItems',
    transactItems: [
      { table: '__TABLE__', key: util.dynamodb.toMapValues({ label: ctx.args.name }) },
      { table: '__TABLE__', key: util.dynamodb.toMapValues({ label: second }) },
    ],
  };
}

export function response(ctx) {
  const errorType = ctx.error ? ctx.error.type : null;
  const detail = ctx.error ? ctx.error.message : null;
  if (ctx.result === null || ctx.result === undefined) {
    return { errorType: errorType, detail: detail, fields: null };
  }
  const fields = Object.keys(ctx.result);
  fields.sort();
  return {
    errorType: errorType,
    detail: detail,
    fields: fields,
    items: ctx.result.items,
    reasons: ctx.result.cancellationReasons,
  };
}
"""

CANCELLED = "DynamoDB:TransactionCanceledException"
# The error message lists each request item's reason code in order, ahead of the service suffix.
CANCELLED_DETAIL = (
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[None, ValidationError]"
)
MISTYPED_REASON = {
    "type": "ValidationError",
    "message": "The provided key element does not match the schema",
}
PROPAGATING = ("not authorized", "security token included in the request is invalid")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _wait_schema(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it settles, inside the check's own budget."""
    stop = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            return
        assert status["status"] != "FAILED", f"schema build failed: {status!r}"
        assert time.monotonic() < stop, f"schema build never settled: {status!r}"
        time.sleep(2)


def _inspect(ctx, url: str, api_key: str, name: str, mistype: bool) -> dict:
    """The decoded ``inspect`` payload; a GraphQL error fails the check, quoting the body."""
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": INSPECT, "variables": {"n": name, "m": mistype}},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    body = resp.json()
    assert not body.get("errors"), f"inspect({name!r}, {mistype!r}) carried errors: {body!r}"
    return json.loads(body["data"]["inspect"])


def _first_inspect(ctx, url: str, api_key: str, name: str) -> dict:
    """The control read, repeated with backoff while the fresh role is not yet assumable."""
    pause = 1.0
    got = {}
    for _ in range(8):
        got = _inspect(ctx, url, api_key, name, False)
        # A role created moments ago is refused in these forms until IAM has propagated it.
        detail = got.get("detail") or ""
        if got.get("errorType") != "Unauthorized" and not any(m in detail for m in PROPAGATING):
            return got
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return got


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A cancelled TransactGetItems still hands the response handler a result holding exactly
    items (null) and cancellationReasons (one per request item, in order); a committed one holds
    the same two keys, the items in order ({} where absent) and null reasons.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-tgshape-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "label", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "label", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-tgshape-")[:64]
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
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-labels",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-labels"), "NoSuchEntity"
    ))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-tgshape-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    _wait_schema(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="labels",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="labels"), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="inspect",
        dataSourceName="labels",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER.replace("__TABLE__", table),
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="inspect"),
        "NotFoundException",
    ))
    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException"
    ))
    url = api.get("uris", {}).get("GRAPHQL")
    assert url, f"the API published no GRAPHQL address: {api.get('uris')!r}"

    ddb.put_item(TableName=table, Item={"label": {"S": "amber"}, "shade": {"N": "5"}})

    committed = _first_inspect(ctx, url, key_id, "amber")
    assert committed == {
        "errorType": None,
        "detail": None,
        "fields": ["cancellationReasons", "items"],
        "items": [{"label": "amber", "shade": 5}, {}],
        "reasons": None,
    }, f"a committed read with one absent key handed the response handler {committed!r}"

    cancelled = _inspect(ctx, url, key_id, "amber", True)
    assert cancelled["errorType"] == CANCELLED, (
        f"a read with one mistyped key failed as {cancelled['errorType']!r}, expected {CANCELLED!r}"
    )
    detail = (cancelled["detail"] or "").split(" (Service: ")[0]
    assert detail == CANCELLED_DETAIL, (
        f"a read with one mistyped key carried the message {detail!r}, "
        f"expected {CANCELLED_DETAIL!r}"
    )
    assert cancelled["fields"] == ["cancellationReasons", "items"], (
        f"a cancelled read's result held the keys {cancelled['fields']!r}"
    )
    assert cancelled["items"] is None, f"a cancelled read still returned items {cancelled['items']!r}"
    reasons = cancelled["reasons"]
    assert isinstance(reasons, list) and len(reasons) == 2, (
        f"a cancelled read of two request items carried reasons {reasons!r}"
    )
    assert reasons[0] == {"type": "None", "message": "None"}, (
        f"the well-typed first request item's reason was {reasons[0]!r}"
    )
    assert reasons[1] == MISTYPED_REASON, (
        f"the mistyped second request item's reason was {reasons[1]!r}, "
        f"expected {MISTYPED_REASON!r}"
    )

    again = _inspect(ctx, url, key_id, "amber", False)
    assert again == committed, f"the well-typed read after the cancellation answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
