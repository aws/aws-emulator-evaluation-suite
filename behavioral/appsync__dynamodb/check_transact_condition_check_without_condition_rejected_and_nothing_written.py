"""transact-condition-check-without-condition-rejected-and-nothing-written."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-condition-check-without-condition-rejected-and-nothing-written"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Mutation {
  guarded(guard: String!, target: String!): Int
  unguarded(guard: String!, target: String!): Int
}
type Query { ping: Int }
schema { query: Query mutation: Mutation }
"""

GUARDED = """{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "@TABLE@",
      "operation": "ConditionCheck",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.guard) },
      "condition": { "expression": "attribute_exists(id)" }
    },
    {
      "table": "@TABLE@",
      "operation": "PutItem",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.target) },
      "attributeValues": { "origin": $util.dynamodb.toDynamoDBJson("transaction") }
    }
  ]
}"""

# The same transaction with the ConditionCheck's condition section left out.
UNGUARDED = """{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "@TABLE@",
      "operation": "ConditionCheck",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.guard) }
    },
    {
      "table": "@TABLE@",
      "operation": "PutItem",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.target) },
      "attributeValues": { "origin": $util.dynamodb.toDynamoDBJson("transaction") }
    }
  ]
}"""

COUNT_KEYS = (
    "#if($ctx.error)$util.error($ctx.error.message, $ctx.error.type)#end"
    "$util.toJson($ctx.result.keys.size())"
)

GUARDED_DOC = "mutation G($g: String!, $t: String!) { guarded(guard: $g, target: $t) }"
UNGUARDED_DOC = "mutation U($g: String!, $t: String!) { unguarded(guard: $g, target: $t) }"

_ROLE_LAG = ("Unauthorized", "is not authorized to perform", "Unable to assume role", "security token included")


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, inside what the runner leaves, never below 5."""
    left = ctx.time_left()
    return max(5.0, min(cap, (left if left is not None else cap) - 20.0))


def _gone(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gql(ctx, url: str, key: str, doc: str, variables: dict) -> dict:
    target, extra = ctx.endpoint_route(url)
    body = json.dumps({"query": doc, "variables": variables}).encode()
    req = urllib.request.Request(target, data=body, method="POST", headers=dict(extra))
    req.add_header("content-type", "application/json")
    req.add_header("x-api-key", key)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


def _gql_after_role(ctx, url: str, key: str, doc: str, variables: dict) -> dict:
    """Send once the data source role is usable; only a role-propagation error is resent."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    pause = 2.0
    for _ in range(10):
        answer = _gql(ctx, url, key, doc, variables)
        text = " ".join(
            f"{e.get('errorType')} {e.get('message')}" for e in answer.get("errors") or []
        )
        if not any(marker in text for marker in _ROLE_LAG) or time.monotonic() > deadline:
            return answer
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    return answer



def _stack(ctx, actions: list[str], resolvers: list[tuple[str, str, str, str]]):
    """A table keyed on ``id``, a role granting ``actions`` on it, and an API-key GraphQL API."""
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-guard-")
    arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    role = ctx.unique_name("sim2real-xsvc-guard-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="table", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="table"), "NoSuchEntity")
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-guard-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert state["status"] != "FAILED", f"schema was refused: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} at the deadline"
        time.sleep(2)

    source = "tbl_" + ctx.unique_name("ds").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_gone(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
    ))
    for type_name, field, request, response in resolvers:
        appsync.create_resolver(
            apiId=api_id, typeName=type_name, fieldName=field, dataSourceName=source,
            requestMappingTemplate=request.replace("@TABLE@", table),
            responseMappingTemplate=response,
        )
        ctx.on_cleanup(_gone(
            lambda t=type_name, f=field: appsync.delete_resolver(
                apiId=api_id, typeName=t, fieldName=f
            ),
            "NotFoundException",
        ))
    return ddb, table, api["uris"]["GRAPHQL"], key


def _stored(ddb, table: str, item_id: str) -> dict:
    return ddb.get_item(
        TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True
    ).get("Item", {})

@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A ConditionCheck in a TransactWriteItems resolver must carry a condition section: without
    one the field errors and the PutItem beside it is not written, while the guarded twin writes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transaction-condition-expressions.html
    """
    ddb, table, url, key = _stack(
        ctx,
        ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:ConditionCheckItem"],
        [
            ("Mutation", "guarded", GUARDED, COUNT_KEYS),
            ("Mutation", "unguarded", UNGUARDED, COUNT_KEYS),
        ],
    )
    guard = ctx.unique_name("guard")
    ddb.put_item(TableName=table, Item={"id": {"S": guard}, "origin": {"S": "seed"}})

    kept = ctx.unique_name("kept")
    ok = _gql_after_role(ctx, url, key, GUARDED_DOC, {"g": guard, "t": kept})
    assert not ok.get("errors") and ok["data"]["guarded"] == 2, (
        f"the transaction with a condition on its ConditionCheck should write: {ok!r}"
    )
    assert _stored(ddb, table, kept) == {"id": {"S": kept}, "origin": {"S": "transaction"}}, (
        f"the guarded transaction's PutItem is not in the table: {_stored(ddb, table, kept)!r}"
    )

    lost = ctx.unique_name("lost")
    bad = _gql_after_role(ctx, url, key, UNGUARDED_DOC, {"g": guard, "t": lost})
    errors = bad.get("errors") or []
    got = [(e.get("errorType"), e.get("message")) for e in errors]
    assert got == [("MappingTemplate", "TransactConditionCheck requires a condition to be provided.")], (
        f"a ConditionCheck with no condition section answered {got!r}"
    )
    assert bad.get("data") == {"unguarded": None}, f"the refused field still resolved: {bad!r}"
    assert _stored(ddb, table, lost) == {}, (
        f"the refused transaction's PutItem landed anyway: {_stored(ddb, table, lost)!r}"
    )
    assert _stored(ddb, table, guard) == {"id": {"S": guard}, "origin": {"S": "seed"}}, (
        f"the checked item changed: {_stored(ddb, table, guard)!r}"
    )

    again = _gql_after_role(ctx, url, key, GUARDED_DOC, {"g": guard, "t": lost})
    assert not again.get("errors") and again["data"]["guarded"] == 2, (
        f"the same write with the condition restored should succeed: {again!r}"
    )
    assert _stored(ddb, table, lost) == {"id": {"S": lost}, "origin": {"S": "transaction"}}, (
        f"after restoring the condition the item is {_stored(ddb, table, lost)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
