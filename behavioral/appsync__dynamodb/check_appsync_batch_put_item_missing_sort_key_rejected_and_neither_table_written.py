"""appsync-batch-put-item-missing-sort-key-rejected-and-neither-table-written."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-batch-put-item-missing-sort-key-rejected-and-neither-table-written"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
type Query { ping: String }
type Mutation { shelve(shelf: ID!, isbn: String!, title: String!, partial: Boolean!): String }
schema { query: Query mutation: Mutation }
"""

_SHELVE = (
    "mutation B($s: ID!, $i: String!, $t: String!, $p: Boolean!) "
    "{ shelve(shelf: $s, isbn: $i, title: $t, partial: $p) }"
)

# The book row omits its sort key when ``partial`` is set, so it is not a full item.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const a = ctx.args;
  const book = a.partial ? { shelf: a.shelf, title: a.title } : { shelf: a.shelf, isbn: a.isbn, title: a.title };
  const tables = {};
  tables['@SHELVES@'] = [util.dynamodb.toMapValues({ shelf: a.shelf, books: 1 })];
  tables['@BOOKS@'] = [util.dynamodb.toMapValues(book)];
  return { operation: 'BatchPutItem', tables: tables };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return JSON.stringify({ data: ctx.result.data, unprocessed: ctx.result.unprocessedItems });
}
"""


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


def _window(ctx, cap: float) -> float:
    """How long a wait may run: ``cap`` at most, within the runner's time left, at least 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _make_table(ctx, ddb, prefix: str, keys: list[str]) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ctx, ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _drop_table(ctx, ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    until = time.monotonic() + _window(ctx, 120.0)
    while time.monotonic() < until:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name} still listed after its delete")


def _drop_role(iam, name: str) -> None:
    for step in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-writes"),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _schema_built(ctx, appsync, api_id: str) -> None:
    until = time.monotonic() + _window(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        if status["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {status.get('details')!r}")
        if time.monotonic() > until:
            raise AssertionError(f"schema creation remained {status['status']!r}")
        time.sleep(2)


def _role_pending(errors: list) -> bool:
    """Whether every sign in ``errors`` is of a service role AppSync cannot use yet."""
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


def _shelve(ctx, url: str, api_key: str, variables: dict) -> dict:
    target, extra = ctx.endpoint_route(url)
    reply = requests.post(
        target,
        json={"query": _SHELVE, "variables": variables},
        headers={"x-api-key": api_key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert reply.status_code == 200, f"GraphQL answered HTTP {reply.status_code}: {reply.text[:300]}"
    return reply.json()


def _shelve_when_role_ready(ctx, url: str, api_key: str, variables: dict) -> dict:
    """A mutation, sent again only while the new service role is still propagating."""
    pause = 2.0
    until = time.monotonic() + _window(ctx, 90.0)
    for _ in range(9):
        body = _shelve(ctx, url, api_key, variables)
        if not _role_pending(body.get("errors") or []) or time.monotonic() > until:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _count(ddb, table: str, shelf: str) -> int:
    return ddb.query(
        TableName=table,
        KeyConditionExpression="shelf = :s",
        ExpressionAttributeValues={":s": {"S": shelf}},
        Select="COUNT",
        ConsistentRead=True,
    )["Count"]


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
    """A BatchPutItem request names each table and the full items to put there: full items land in
    both tables, while a batch whose item lacks its sort key is refused and writes neither table.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-put-item.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")
    shelves, shelves_arn = _make_table(ctx, ddb, "sim2real-xsvc-shelves-", ["shelf"])
    books, books_arn = _make_table(ctx, ddb, "sim2real-xsvc-books-", ["shelf", "isbn"])

    role = ctx.unique_name("sim2real-xsvc-shelve-")[:64]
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
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:BatchWriteItem"], "Resource": [shelves_arn, books_arn]}
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="batch-writes", PolicyDocument=json.dumps(grant))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-shelve-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_built(ctx, appsync, api_id)

    source = "library_" + ctx.unique_name("ds").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": shelves, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="shelve",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE.replace("@SHELVES@", shelves).replace("@BOOKS@", books),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="shelve"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real shelve")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"))
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    full = {"s": "aisle-3", "i": "978-0-00-000001-1", "t": "Tides", "p": False}
    ok = _shelve_when_role_ready(ctx, url, api_key, full)
    assert "errors" not in ok, f"a batch of full items failed: {ok.get('errors')!r}"
    result = json.loads(ok["data"]["shelve"])
    assert result["data"] == {
        shelves: [{"shelf": "aisle-3", "books": 1}],
        books: [{"shelf": "aisle-3", "isbn": "978-0-00-000001-1", "title": "Tides"}],
    }, f"the batch reported inserted items {result['data']!r}"
    assert not result["unprocessed"] or all(not v for v in result["unprocessed"].values()), (
        f"a fully applied batch reported unprocessed items {result['unprocessed']!r}"
    )
    shelf_row = ddb.get_item(TableName=shelves, Key={"shelf": {"S": "aisle-3"}}, ConsistentRead=True).get("Item")
    assert shelf_row == {"shelf": {"S": "aisle-3"}, "books": {"N": "1"}}, f"the shelves row reads {shelf_row!r}"
    book_row = ddb.get_item(
        TableName=books,
        Key={"shelf": {"S": "aisle-3"}, "isbn": {"S": "978-0-00-000001-1"}},
        ConsistentRead=True,
    ).get("Item")
    assert book_row == {
        "shelf": {"S": "aisle-3"},
        "isbn": {"S": "978-0-00-000001-1"},
        "title": {"S": "Tides"},
    }, f"the books row reads {book_row!r}"

    partial = {"s": "aisle-4", "i": "978-0-00-000002-8", "t": "Dunes", "p": True}
    refused = _shelve_when_role_ready(ctx, url, api_key, partial)
    assert refused.get("data") == {"shelve": None}, f"the refused batch returned data {refused!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {refused!r}"
    # DynamoDB's message is followed by a per-request "(Service: ..., Request ID: ...)" tail.
    got = (errors[0].get("errorType"), errors[0].get("message", "").split(" (Service: ")[0])
    assert got == ("DynamoDB:DynamoDbException", "The provided key element does not match the schema"), (
        f"a batch item without its sort key answered {got!r}"
    )
    assert _count(ddb, shelves, "aisle-4") == 0, "the refused batch still wrote its shelves item"
    assert _count(ddb, books, "aisle-4") == 0, "the refused batch still wrote a books item"

    partial["p"] = False
    mended = _shelve_when_role_ready(ctx, url, api_key, partial)
    assert "errors" not in mended, f"the same batch with full items failed: {mended.get('errors')!r}"
    assert _count(ddb, shelves, "aisle-4") == 1, "the mended batch did not write its shelves item"
    assert _count(ddb, books, "aisle-4") == 1, "the mended batch did not write its books item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
