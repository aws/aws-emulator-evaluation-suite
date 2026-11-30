"""appsync-vtl-transact-condition-check-failure-returns-stored-item-in-cancellation-reasons."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-condition-check-failure-returns-stored-item-in-cancellation-reasons"
GROUP = "dynamodb-transactions"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Query { ping: String }
type Mutation {
  bump(account: ID!, gate: ID!, expected: String!, fetchOld: Boolean!): AWSJSON
}
schema { query: Query mutation: Mutation }
"""

_REQUEST = """
{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "@LEDGER@",
      "operation": "UpdateItem",
      "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.account) },
      "update": {
        "expression": "SET tally = tally + :step",
        "expressionValues": { ":step": { "N": "1" } }
      }
    },
    {
      "table": "@GATES@",
      "operation": "ConditionCheck",
      "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.gate) },
      "condition": {
        "expression": "#p = :want",
        "expressionNames": { "#p": "phase" },
        "expressionValues": { ":want": $util.dynamodb.toDynamoDBJson($ctx.args.expected) },
        "returnValuesOnConditionCheckFailure": $ctx.args.fetchOld
      }
    }
  ]
}
"""

_RESPONSE = """
#if($ctx.error)
$util.appendError($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)
"""

_MUTATION = (
    "mutation B($a: ID!, $g: ID!, $e: String!, $f: Boolean!) "
    "{ bump(account: $a, gate: $g, expected: $e, fetchOld: $f) }"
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


def _make_table(ctx, ddb, name: str) -> str:
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda n=name: ddb.delete_table(TableName=n), "ResourceNotFoundException"))
    return arn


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


def _headline(error: dict) -> tuple:
    # A DynamoDB-originated message may end with a per-request "(Service: ...)" suffix.
    return error.get("errorType"), str(error.get("message", "")).partition(" (Service: ")[0]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A failed ConditionCheck cancels a VTL TransactWriteItems resolver: cancellationReasons holds the
    stored item at the failing index unless returnValuesOnConditionCheckFailure is false, and the
    UpdateItem on the other table is not applied; with the condition met both items commit.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transaction-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    ledger = ctx.unique_name("sim2real-xsvc-ledger-")
    gates = ctx.unique_name("sim2real-xsvc-gates-")
    role = ctx.unique_name("sim2real-xsvc-txrole-")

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

    ledger_arn = _make_table(ctx, ddb, ledger)
    gates_arn = _make_table(ctx, ddb, gates)
    iam.put_role_policy(
        RoleName=role,
        PolicyName="transact-two-tables",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"],
                           "Resource": [ledger_arn, gates_arn]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="transact-two-tables"), "NoSuchEntity"
    ))

    waiter = ddb.get_waiter("table_exists")
    for name in (ledger, gates):
        waiter.wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.put_item(TableName=ledger, Item={"pk": {"S": "acct-1"}, "tally": {"N": "10"}})
    gate_item = {"pk": {"S": "gate-1"}, "phase": {"S": "open"}, "owner": {"S": "team-a"}}
    ddb.put_item(TableName=gates, Item=gate_item)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-tx-"),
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
        name="ledger_ds",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": ledger, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="bump",
        dataSourceName="ledger_ds",
        requestMappingTemplate=_REQUEST.replace("@LEDGER@", ledger).replace("@GATES@", gates),
        responseMappingTemplate=_RESPONSE,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    ok = _call_once_role_usable(
        ctx, url, key, {"a": "acct-1", "g": "gate-1", "e": "open", "f": True}
    )
    assert not ok.get("errors"), f"the transaction with its condition met reported {ok.get('errors')!r}"
    committed = json.loads(ok["data"]["bump"])
    assert committed == {"keys": [{"pk": "acct-1"}, {"pk": "gate-1"}], "cancellationReasons": None}, (
        f"a committed transaction returned {committed!r}"
    )
    tally = _stored(ddb, ledger, "acct-1")
    assert tally == {"pk": {"S": "acct-1"}, "tally": {"N": "11"}}, f"after the commit the ledger reads {tally!r}"

    expected_error = (
        "DynamoDB:TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    )
    for fetch_old in (True, False):
        bad = _call(ctx, url, key, {"a": "acct-1", "g": "gate-1", "e": "closed", "f": fetch_old})
        errors = bad.get("errors") or []
        assert len(errors) == 1, f"fetchOld={fetch_old}: expected one GraphQL error, got {errors!r}"
        got = _headline(errors[0])
        assert got == expected_error, f"fetchOld={fetch_old}: expected {expected_error!r}, got {got!r}"
        result = json.loads(bad["data"]["bump"])
        reasons = result.get("cancellationReasons")
        assert result.get("keys") is None, f"fetchOld={fetch_old}: a cancelled transaction listed keys {result!r}"
        assert isinstance(reasons, list) and len(reasons) == 2, (
            f"fetchOld={fetch_old}: expected one reason per request item, got {reasons!r}"
        )
        assert reasons[0].get("type") == "None" and reasons[0].get("item") is None, (
            f"fetchOld={fetch_old}: the UpdateItem's reason was {reasons[0]!r}"
        )
        assert reasons[1].get("type") == "ConditionalCheckFailed", (
            f"fetchOld={fetch_old}: the ConditionCheck's reason was {reasons[1]!r}"
        )
        want_item = {"pk": "gate-1", "phase": "open", "owner": "team-a"} if fetch_old else None
        assert reasons[1].get("item") == want_item, (
            f"fetchOld={fetch_old}: the failing index carried item {reasons[1].get('item')!r}, "
            f"expected {want_item!r}"
        )
        kept = _stored(ddb, ledger, "acct-1")
        assert kept == {"pk": {"S": "acct-1"}, "tally": {"N": "11"}}, (
            f"fetchOld={fetch_old}: the cancelled transaction changed the ledger to {kept!r}"
        )

    gate_now = _stored(ddb, gates, "gate-1")
    assert gate_now == gate_item, f"the condition-checked item changed to {gate_now!r}"

    again = _call(ctx, url, key, {"a": "acct-1", "g": "gate-1", "e": "open", "f": True})
    assert not again.get("errors"), f"the met condition was refused after the failures: {again.get('errors')!r}"
    final = _stored(ddb, ledger, "acct-1")
    assert final == {"pk": {"S": "acct-1"}, "tally": {"N": "12"}}, f"the second commit left the ledger at {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
