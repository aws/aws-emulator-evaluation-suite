"""js-transact-delete-with-unmet-condition-rejected-while-unconditioned-delete-removes-item."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-transact-delete-with-unmet-condition-rejected-while-unconditioned-delete-removes-item"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { noop: String }
type Mutation { purge(pk: ID!, owner: String): Boolean }
schema { query: Query mutation: Mutation }
"""

PURGE_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const { pk, owner } = ctx.args;
  const entry = { table: '__TABLE__', operation: 'DeleteItem', key: util.dynamodb.toMapValues({ pk }) };
  if (owner) {
    entry.condition = {
      expression: '#o = :o',
      expressionNames: { '#o': 'owner' },
      expressionValues: util.dynamodb.toMapValues({ ':o': owner }),
    };
  }
  return { operation: 'TransactWriteItems', transactItems: [entry] };
}

export function response(ctx) {
  if (ctx.error) {
    const reasons = (ctx.result && ctx.result.cancellationReasons) || [];
    util.error(ctx.error.message, ctx.error.type, null, { reasons: reasons.map((r) => r.type) });
  }
  return true;
}
"""

PURGE = "mutation P($pk: ID!, $owner: String) { purge(pk: $pk, owner: $owner) }"

REFUSAL_TYPE = "DynamoDB:TransactionCanceledException"
REFUSAL_MESSAGE = "Transaction cancelled, please refer cancellation reasons for specific reasons [ConditionalCheckFailed]"


def _teardown(undo, *gone: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, uri: str, key: str, query: str, variables: dict) -> dict:
    """POST one GraphQL operation with the API key and return the decoded body."""
    req = urllib.request.Request(
        ctx.endpoint_url(uri),
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


def _first_success(ctx, uri: str, key: str, query: str, variables: dict) -> dict:
    """Send until the answer is no longer a service-role authorization error the new role causes."""
    body: dict = {}
    for attempt in range(10):
        body = _post(ctx, uri, key, query, variables)
        text = json.dumps(body.get("errors") or [])
        if "not authorized" not in text and "assume" not in text.lower():
            return body
        time.sleep(min(2 ** attempt, 8, max(1.0, (ctx.time_left() or 300.0) - 30)))
    return body


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A transactional DeleteItem whose condition fails cancels the transaction and keeps the item,
    while the same DeleteItem with no condition deletes it unconditionally, even once it is gone.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transaction-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-txd-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    role = ctx.unique_name("sim2real-xsvc-txd-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                      "Principal": {"Service": "appsync.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["dynamodb:DeleteItem"],
                                                      "Resource": created["TableArn"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="delete-only", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="delete-only"),
                             "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-txd-api-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 300.0) - 60))
    state = appsync.get_schema_creation_status(apiId=api_id)
    while state["status"] not in ("SUCCESS", "FAILED", "ACTIVE") and time.monotonic() < deadline:
        time.sleep(2)
        state = appsync.get_schema_creation_status(apiId=api_id)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema did not deploy: {state!r}"

    source = "ledger_" + ctx.unique_name("t").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="purge", dataSourceName=source,
                            kind="UNIT", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
                            code=PURGE_CODE.replace("__TABLE__", table))
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="purge"),
        "NotFoundException"))

    uri = api["uris"]["GRAPHQL"]
    first, second = ctx.unique_name("row-a-"), ctx.unique_name("row-b-")
    for pk in (first, second):
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "owner": {"S": "ana"}})

    refused = _first_success(ctx, uri, key, PURGE, {"pk": first, "owner": "bob"})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"a delete conditioned on the wrong owner answered {refused!r}, expected one error"
    # The service appends the request id it was answered with; grade the text before it.
    got = (errors[0].get("errorType"), str(errors[0].get("message")).split(" (Service: ")[0])
    assert got == (REFUSAL_TYPE, REFUSAL_MESSAGE), f"refusal was {got!r}"
    info = errors[0].get("errorInfo") or {}
    assert info.get("reasons") == ["ConditionalCheckFailed"], f"cancellation reasons were {info!r}"
    kept = ddb.get_item(TableName=table, Key={"pk": {"S": first}}, ConsistentRead=True).get("Item")
    assert kept == {"pk": {"S": first}, "owner": {"S": "ana"}}, f"after the cancelled delete DynamoDB holds {kept!r}"

    held = _post(ctx, uri, key, PURGE, {"pk": second, "owner": "ana"})
    assert held == {"data": {"purge": True}}, f"a delete whose owner condition holds answered {held!r}"
    gone = ddb.get_item(TableName=table, Key={"pk": {"S": second}}, ConsistentRead=True).get("Item")
    assert gone is None, f"the item whose condition held is still stored: {gone!r}"

    for attempt in ("present", "absent"):
        plain = _post(ctx, uri, key, PURGE, {"pk": first})
        assert plain == {"data": {"purge": True}}, f"an unconditioned delete of the {attempt} item answered {plain!r}"
        left = ddb.get_item(TableName=table, Key={"pk": {"S": first}}, ConsistentRead=True).get("Item")
        assert left is None, f"after an unconditioned delete of the {attempt} item DynamoDB holds {left!r}"

    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 0, f"table holds {count} items after both deletes, expected 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
