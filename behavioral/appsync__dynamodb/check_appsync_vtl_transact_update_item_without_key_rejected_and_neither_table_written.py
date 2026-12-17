"""appsync-vtl-transact-update-item-without-key-rejected-and-neither-table-written."""
from __future__ import annotations

import json
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-update-item-without-key-rejected-and-neither-table-written"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { noop: String }
type Mutation { record(entry: ID!, tally: ID!, keyed: Boolean!): Int }
schema { query: Query mutation: Mutation }
"""

RECORD = "mutation R($e: ID!, $t: ID!, $k: Boolean!) { record(entry: $e, tally: $t, keyed: $k) }"

# A journal PutItem and a tally UpdateItem in one transaction over two tables; the UpdateItem gets
# its key only when the caller asks for it.
REQUEST = """#set($bump = {
  "table": "@TALLY@",
  "operation": "UpdateItem",
  "update": {
    "expression": "SET hits = hits + :one",
    "expressionValues": { ":one": { "N": "1" } }
  }
})
#if($ctx.args.keyed)
$util.qr($bump.put("key", { "name": $util.dynamodb.toDynamoDB($ctx.args.tally) }))
#end
{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "@JOURNAL@",
      "operation": "PutItem",
      "key": { "entry": $util.dynamodb.toDynamoDBJson($ctx.args.entry) },
      "attributeValues": { "tally": $util.dynamodb.toDynamoDBJson($ctx.args.tally) }
    },
    $util.toJson($bump)
  ]
}
"""

RESPONSE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.keys.size())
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


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 45.0))


def _schema_built(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it succeeds; a failed or stuck build fails the check."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"the schema did not build: {state!r}"
        assert time.monotonic() < deadline, f"the schema build stayed at {state['status']!r}"
        time.sleep(2)


def _make_table(ddb, name: str, hash_key: str) -> str:
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": hash_key, "AttributeType": "S"}],
        KeySchema=[{"AttributeName": hash_key, "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _post(ctx, url: str, api_key: str, variables: dict) -> dict:
    req = urllib.request.Request(
        ctx.endpoint_url(url),
        data=json.dumps({"query": RECORD, "variables": variables}).encode(),
        headers={"content-type": "application/json", "x-api-key": api_key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        status, body = resp.status, resp.read()
    assert status == 200, f"GraphQL answered HTTP {status}: {body[:300]!r}"
    return json.loads(body)


def _keyed_until_role_works(ctx, url: str, api_key: str, entry: str, tally: str) -> dict:
    """The keyed transaction, retried while AppSync is still refused the just-created role."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    pause = 2.0
    for _ in range(10):
        reply = _post(ctx, url, api_key, {"e": entry, "t": tally, "k": True})
        kinds = {e.get("errorType") for e in reply.get("errors") or []}
        if not ({"Unauthorized", "DynamoDB:AccessDeniedException"} & kinds) or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return reply


def _hits(ddb, table: str, name: str):
    item = ddb.get_item(TableName=table, Key={"name": {"S": name}}, ConsistentRead=True).get("Item")
    assert item is not None, f"the tally row {name!r} is gone from its table"
    return item["hits"]


def _journal(ddb, table: str, entry: str):
    return ddb.get_item(TableName=table, Key={"entry": {"S": entry}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An UpdateItem in a VTL TransactWriteItems request needs its key: without one the mutation is
    refused and the PutItem on the other table is not applied; the keyed request writes both tables.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    journal = ctx.unique_name("sim2real-xsvc-txjournal-")
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, journal), "ResourceNotFoundException"))
    journal_arn = _make_table(ddb, journal, "entry")
    tally = ctx.unique_name("sim2real-xsvc-txtally-")
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, tally), "ResourceNotFoundException"))
    tally_arn = _make_table(ddb, tally, "name")
    counter = ctx.unique_name("counter-")
    ddb.put_item(TableName=tally, Item={"name": {"S": counter}, "hits": {"N": "0"}})

    role = ctx.unique_name("sim2real-xsvc-txupd-")[:64]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role,
        PolicyName="journal-and-tally",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": journal_arn},
                {"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": tally_arn},
            ],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-txupd-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    _schema_built(ctx, appsync, api_id)

    source = "ledger_" + ctx.unique_name("t").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": journal, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="record", dataSourceName=source,
        requestMappingTemplate=REQUEST.replace("@TALLY@", tally).replace("@JOURNAL@", journal),
        responseMappingTemplate=RESPONSE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="record"),
        "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real tally")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException"))
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    first = ctx.unique_name("entry-")
    control = _keyed_until_role_works(ctx, url, api_key, first, counter)
    assert control == {"data": {"record": 2}}, f"the keyed transaction answered {control!r}"
    assert _journal(ddb, journal, first) == {"entry": {"S": first}, "tally": {"S": counter}}, (
        "the keyed transaction did not store its journal row"
    )
    assert _hits(ddb, tally, counter) == {"N": "1"}, "the keyed transaction did not bump the tally"

    second = ctx.unique_name("entry-")
    refused = _post(ctx, url, api_key, {"e": second, "t": counter, "k": False})
    assert refused.get("data") == {"record": None}, f"the keyless transaction returned {refused.get('data')!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the keyless UpdateItem, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    want = ("MappingTemplate", "TransactUpdateItem requires a key to be provided")
    assert got == want, f"keyless UpdateItem: expected {want!r}, got {got!r}"
    assert _journal(ddb, journal, second) is None, "the refused transaction still stored its journal row"
    assert _hits(ddb, tally, counter) == {"N": "1"}, "the refused transaction still changed the tally"

    retried = _post(ctx, url, api_key, {"e": second, "t": counter, "k": True})
    assert retried == {"data": {"record": 2}}, f"the same transaction with its key answered {retried!r}"
    assert _journal(ddb, journal, second) == {"entry": {"S": second}, "tally": {"S": counter}}, (
        "the keyed retry did not store its journal row"
    )
    assert _hits(ddb, tally, counter) == {"N": "2"}, "the keyed retry did not bump the tally"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
