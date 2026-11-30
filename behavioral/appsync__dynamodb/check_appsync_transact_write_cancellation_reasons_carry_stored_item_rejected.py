"""appsync-transact-write-cancellation-reasons-carry-stored-item-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-write-cancellation-reasons-carry-stored-item-rejected"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { ping: String }
type Mutation { retire(doc: ID!, rev: Int!, note: ID!, keep: Boolean!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

RETIRE = (
    "mutation T($d: ID!, $r: Int!, $n: ID!, $k: Boolean!) "
    "{ retire(doc: $d, rev: $r, note: $n, keep: $k) }"
)

# Item 0 writes a note row; item 1 deletes the document only at the expected revision. The
# response hands back the whole invocation result so the caller sees cancellationReasons as is.
CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const deleteDoc = {
    table: TABLE,
    operation: 'DeleteItem',
    key: util.dynamodb.toMapValues({ pk: ctx.args.doc }),
    condition: {
      expression: '#rv = :rv',
      expressionNames: { '#rv': 'rev' },
      expressionValues: util.dynamodb.toMapValues({ ':rv': ctx.args.rev }),
    },
  };
  if (!ctx.args.keep) {
    deleteDoc.condition.returnValuesOnConditionCheckFailure = false;
  }
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      {
        table: TABLE,
        operation: 'PutItem',
        key: util.dynamodb.toMapValues({ pk: ctx.args.note }),
        attributeValues: util.dynamodb.toMapValues({ about: ctx.args.doc }),
      },
      deleteDoc,
    ],
  };
}

export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { failure: failure, result: ctx.result === undefined ? null : ctx.result };
}
"""


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _drop_inline_policy(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="docs-table")


def _deadline(ctx, want_s: float) -> float:
    """A monotonic deadline of ``want_s`` seconds, never past the check's own budget, floor 20 s."""
    return time.monotonic() + max(20.0, min(want_s, (ctx.time_left() or 300.0) - 30.0))


def _schema_ready(ctx, appsync, api_id: str) -> None:
    until = _deadline(ctx, 150)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"the schema did not build: {state!r}"
        assert time.monotonic() < until, f"the schema build stayed {state['status']!r}"
        time.sleep(2)


def _retire(ctx, url: str, api_key: str, doc: str, rev: int, note: str, keep: bool) -> dict:
    """The decoded ``retire`` answer: ``{"failure": ..., "result": ...}``."""
    target, headers = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": RETIRE, "variables": {"d": doc, "r": rev, "n": note, "k": keep}},
        headers={"x-api-key": api_key, **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    body = resp.json()
    assert not body.get("errors"), f"the retire mutation carried GraphQL errors: {body!r}"
    return json.loads(body["data"]["retire"])


def _first_retire(ctx, url: str, api_key: str, *args) -> dict:
    """The first call, repeated while AppSync cannot yet assume the new role."""
    until = _deadline(ctx, 120)
    pause = 1.0
    for _ in range(10):
        got = _retire(ctx, url, api_key, *args)
        failure = got.get("failure") or {}
        if failure.get("type") != "Unauthorized" or time.monotonic() > until:
            return got
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return got


def _stored(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _cancelled(got: dict) -> tuple:
    """``(type, message, reasons)`` of a cancelled transaction, the per-call suffix cut off."""
    failure = got.get("failure")
    if failure is None:
        raise AssertionError(f"the transaction was expected to be cancelled but succeeded: {got!r}")
    message = (failure.get("message") or "").partition(" (Service: ")[0]
    return failure.get("type"), message, (got.get("result") or {}).get("cancellationReasons")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A cancelled TransactWriteItems lists one reason per request item, in order, and by default
    the failing item's reason carries the stored item; returnValuesOnConditionCheckFailure false
    omits it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-docs-")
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

    role = ctx.unique_name("sim2real-xsvc-docs-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="docs-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:GetItem"],
                "Resource": table_arn,
            }],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: _drop_inline_policy(iam, role), "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-docs-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    _schema_ready(ctx, appsync, api_id)

    appsync.create_data_source(
        apiId=api_id,
        name="docstable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="docstable"), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="retire",
        dataSourceName="docstable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=CODE.replace("TABLE", json.dumps(table)),
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="retire"),
        "NotFoundException",
    ))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"
    ))
    assert "GRAPHQL" in api.get("uris", {}), f"the API published no GraphQL address: {api.get('uris')!r}"
    url = api["uris"]["GRAPHQL"]

    for pk, title in (("doc-a", "draft"), ("doc-b", "memo")):
        ddb.put_item(TableName=table, Item={
            "pk": {"S": pk}, "rev": {"N": "3"}, "title": {"S": title},
        })

    # Control: the revision matches, so the delete and the note both land.
    ok = _first_retire(ctx, url, api_key, "doc-a", 3, "note-a", True)
    assert ok["failure"] is None, f"the transaction at the current revision failed: {ok!r}"
    assert ok["result"]["cancellationReasons"] is None, (
        f"a committed transaction reported cancellation reasons {ok['result']!r}"
    )
    assert _stored(ddb, table, "doc-a") is None, "doc-a survived the committed delete"
    assert _stored(ddb, table, "note-a") == {"pk": {"S": "note-a"}, "about": {"S": "doc-a"}}, (
        f"note-a reads {_stored(ddb, table, 'note-a')!r}"
    )

    # A stale revision cancels the transaction; the reason at index 1 holds doc-b as stored.
    stale = _retire(ctx, url, api_key, "doc-b", 2, "note-b", True)
    kind, message, reasons = _cancelled(stale)
    expected = (
        "DynamoDB:TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    )
    assert (kind, message) == expected, f"the stale-revision refusal: expected {expected!r}, got {(kind, message)!r}"
    assert reasons == [
        {"type": "None", "message": "None", "item": None},
        {
            "type": "ConditionalCheckFailed",
            "message": "The conditional request failed",
            "item": {"pk": "doc-b", "rev": 3, "title": "memo"},
        },
    ], f"the cancellation reasons with the default return of the stored item were {reasons!r}"
    assert _stored(ddb, table, "note-b") is None, "the note of the cancelled transaction was written"

    # The same refusal with the stored item turned off carries no item in its reason.
    bare = _retire(ctx, url, api_key, "doc-b", 2, "note-b", False)
    kind, message, reasons = _cancelled(bare)
    assert (kind, message) == expected, f"the refusal without the item: got {(kind, message)!r}"
    assert reasons == [
        {"type": "None", "message": "None", "item": None},
        {"type": "ConditionalCheckFailed", "message": "The conditional request failed", "item": None},
    ], f"the cancellation reasons with returnValuesOnConditionCheckFailure false were {reasons!r}"

    kept = _stored(ddb, table, "doc-b")
    assert kept == {"pk": {"S": "doc-b"}, "rev": {"N": "3"}, "title": {"S": "memo"}}, (
        f"doc-b changed under two cancelled deletes: {kept!r}"
    )

    # The identical call at the current revision commits.
    done = _retire(ctx, url, api_key, "doc-b", 3, "note-b", True)
    assert done["failure"] is None, f"the transaction at doc-b's current revision failed: {done!r}"
    assert _stored(ddb, table, "doc-b") is None, "doc-b survived the delete at its current revision"
    assert _stored(ddb, table, "note-b") == {"pk": {"S": "note-b"}, "about": {"S": "doc-b"}}, (
        f"note-b reads {_stored(ddb, table, 'note-b')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
