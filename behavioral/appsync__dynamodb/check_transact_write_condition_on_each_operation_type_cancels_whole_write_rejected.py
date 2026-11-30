"""transact-write-condition-on-each-operation-type-cancels-whole-write-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-condition-on-each-operation-type-cancels-whole-write-rejected"
GROUP = "transactions"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Mutation {
  settle(p: String!, u: String!, d: String!, c: String!,
         wp: String!, wu: String!, wd: String!, wc: String!): AWSJSON
}
type Query { ping: Int }
schema { query: Query mutation: Mutation }
"""

# Each of the four operation types carries "#st = :want"; wp, wu, wd and wc choose each :want.
SETTLE = """
#set($names = { "#st": "state" })
{
  "version": "2018-05-29",
  "operation": "TransactWriteItems",
  "transactItems": [
    {
      "table": "@TABLE@",
      "operation": "PutItem",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.p) },
      "attributeValues": { "state": $util.dynamodb.toDynamoDBJson("replaced") },
      "condition": {
        "expression": "#st = :want",
        "expressionNames": $util.toJson($names),
        "expressionValues": { ":want": $util.dynamodb.toDynamoDBJson($ctx.args.wp) },
        "returnValuesOnConditionCheckFailure": false
      }
    },
    {
      "table": "@TABLE@",
      "operation": "UpdateItem",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.u) },
      "update": {
        "expression": "SET #st = :next",
        "expressionNames": $util.toJson($names),
        "expressionValues": { ":next": $util.dynamodb.toDynamoDBJson("updated") }
      },
      "condition": {
        "expression": "#st = :want",
        "expressionNames": $util.toJson($names),
        "expressionValues": { ":want": $util.dynamodb.toDynamoDBJson($ctx.args.wu) },
        "returnValuesOnConditionCheckFailure": false
      }
    },
    {
      "table": "@TABLE@",
      "operation": "DeleteItem",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.d) },
      "condition": {
        "expression": "#st = :want",
        "expressionNames": $util.toJson($names),
        "expressionValues": { ":want": $util.dynamodb.toDynamoDBJson($ctx.args.wd) },
        "returnValuesOnConditionCheckFailure": false
      }
    },
    {
      "table": "@TABLE@",
      "operation": "ConditionCheck",
      "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.c) },
      "condition": {
        "expression": "#st = :want",
        "expressionNames": $util.toJson($names),
        "expressionValues": { ":want": $util.dynamodb.toDynamoDBJson($ctx.args.wc) },
        "returnValuesOnConditionCheckFailure": false
      }
    }
  ]
}"""

# An error that is not a transaction cancellation is raised, not folded into the result.
OUTCOME = """#if($ctx.error && !$ctx.result.cancellationReasons)
$util.error($ctx.error.message, $ctx.error.type)
#elseif($ctx.error)
$util.toJson({ "error": $ctx.error.type, "reasons": $ctx.result.cancellationReasons })
#else
$util.toJson({ "error": "none", "keys": $ctx.result.keys.size() })
#end"""

SETTLE_DOC = (
    "mutation S($p: String!, $u: String!, $d: String!, $c: String!, "
    "$wp: String!, $wu: String!, $wd: String!, $wc: String!) "
    "{ settle(p: $p, u: $u, d: $d, c: $c, wp: $wp, wu: $wu, wd: $wd, wc: $wc) }"
)
SLOTS = ("wp", "wu", "wd", "wc")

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
    table = ctx.unique_name("sim2real-xsvc-settle-")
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

    role = ctx.unique_name("sim2real-xsvc-settle-role-")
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
        name=ctx.unique_name("sim2real-xsvc-settle-api-"),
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
    """A false condition on any one of a TransactWriteItems resolver's PutItem, UpdateItem,
    DeleteItem or ConditionCheck cancels the whole write; when all four hold, all four apply.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transaction-condition-expressions.html
    """
    ddb, table, url, key = _stack(
        ctx,
        ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
         "dynamodb:ConditionCheckItem", "dynamodb:GetItem"],
        [("Mutation", "settle", SETTLE, OUTCOME)],
    )
    ids = {slot: ctx.unique_name(slot) for slot in SLOTS}
    for item_id in ids.values():
        ddb.put_item(TableName=table, Item={"id": {"S": item_id}, "state": {"S": "open"}})
    targets = {"p": ids["wp"], "u": ids["wu"], "d": ids["wd"], "c": ids["wc"]}

    for broken in SLOTS:
        wants = {slot: ("closed" if slot == broken else "open") for slot in SLOTS}
        answer = _gql_after_role(ctx, url, key, SETTLE_DOC, {**targets, **wants})
        assert not answer.get("errors"), f"settle with {broken} false errored: {answer!r}"
        outcome = json.loads(answer["data"]["settle"])
        failed = {"type": "ConditionalCheckFailed", "message": "The conditional request failed",
                  "item": None}
        passed = {"type": "None", "message": "None", "item": None}
        want = {
            "error": "DynamoDB:TransactionCanceledException",
            "reasons": [failed if slot == broken else passed for slot in SLOTS],
        }
        assert outcome == want, f"with only {broken} false the transaction gave {outcome!r}"
        for slot, item_id in ids.items():
            held = _stored(ddb, table, item_id)
            assert held == {"id": {"S": item_id}, "state": {"S": "open"}}, (
                f"a write cancelled by {broken} still changed the {slot} item to {held!r}"
            )

    done = _gql_after_role(ctx, url, key, SETTLE_DOC,
                           {**targets, **{slot: "open" for slot in SLOTS}})
    assert not done.get("errors"), f"settle with every condition true errored: {done!r}"
    assert json.loads(done["data"]["settle"]) == {"error": "none", "keys": 4}, (
        f"with every condition true the transaction gave {done['data']['settle']!r}"
    )
    after = {slot: _stored(ddb, table, item_id) for slot, item_id in ids.items()}
    assert after == {
        "wp": {"id": {"S": ids["wp"]}, "state": {"S": "replaced"}},
        "wu": {"id": {"S": ids["wu"]}, "state": {"S": "updated"}},
        "wd": {},
        "wc": {"id": {"S": ids["wc"]}, "state": {"S": "open"}},
    }, f"after the committed transaction the four items are {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
