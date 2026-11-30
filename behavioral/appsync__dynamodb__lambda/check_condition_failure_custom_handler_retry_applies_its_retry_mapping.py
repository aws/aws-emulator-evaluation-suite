"""condition-failure-custom-handler-retry-applies-its-retry-mapping."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-failure-custom-handler-retry-applies-its-retry-mapping"
GROUP = "conditional-writes"
SERVICES = ["appsync", "dynamodb", "lambda"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Note { id: ID! body: String rev: Int }
type Query { note(id: ID!): Note }
type Mutation {
    seed(id: ID!, body: String!): Note
    edit(id: ID!, body: String!, rev: Int!): Note
}
"""

SEED_VTL = """{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": {"id": $util.dynamodb.toDynamoDBJson($ctx.args.id)},
  "attributeValues": {
    "body": $util.dynamodb.toDynamoDBJson($ctx.args.body),
    "rev": {"N": "1"}
  }
}"""

# The edit only applies at the revision the caller read; a stale one goes to the handler.
EDIT_VTL = """#set($next = $ctx.args.rev + 1)
{
  "version": "2017-02-28",
  "operation": "UpdateItem",
  "key": {"id": $util.dynamodb.toDynamoDBJson($ctx.args.id)},
  "update": {
    "expression": "SET #b = :b, #r = :next",
    "expressionNames": {"#b": "body", "#r": "rev"},
    "expressionValues": {
      ":b": $util.dynamodb.toDynamoDBJson($ctx.args.body),
      ":next": {"N": "$next"}
    }
  },
  "condition": {
    "expression": "#r = :rev",
    "expressionNames": {"#r": "rev"},
    "expressionValues": {":rev": {"N": "$ctx.args.rev"}},
    "conditionalCheckFailedHandler": {"strategy": "Custom", "lambdaArn": "%s"}
  }
}"""

RESPONSE_VTL = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

# Rebases a stale edit onto the stored revision and tags the body with the revision it saw.
HANDLER = """def _number(value):
    return int(value["N"]) if isinstance(value, dict) else int(value)


def handler(event, context):
    current = _number(event["currentValue"]["rev"])
    body = event["arguments"]["body"] + "|rebased-on-" + str(current)
    return {
        "action": "retry",
        "retryMapping": {
            "update": {
                "expression": "SET #b = :b, #r = :next",
                "expressionNames": {"#b": "body", "#r": "rev"},
                "expressionValues": {":b": {"S": body}, ":next": {"N": str(current + 1)}},
            },
            "condition": {
                "expression": "#r = :seen",
                "expressionNames": {"#r": "rev"},
                "expressionValues": {":seen": {"N": str(current)}},
                "consistentRead": True,
            },
        },
    }
"""


def _tags_list():
    return [{"Key": "sim2real", "Value": CHECK[:250]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what, cap_s=180.0):
    """Poll ``read`` until ``done`` holds, within the check's remaining time."""
    deadline = time.monotonic() + min(cap_s, max(10.0, (ctx.time_left() or cap_s) - 30.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last observation {last!r}")
        time.sleep(2.0)


def _role(ctx, service, statements):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cond-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_tags_list())["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name,
                                                                PolicyName="access"),
                                 "NoSuchEntity"))
    return arn


def _table(ctx):
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-xsvc-cond-")
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=_tags_list(),
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]

    def drop():
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    _wait_for(ctx, lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
              lambda s: s == "ACTIVE", "the table reaching ACTIVE")
    return name, arn


def _handler(ctx, role_arn):
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", HANDLER)
    name = ctx.unique_name("sim2real-xsvc-cond-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=f"/aws/lambda/{name}"),
                             "ResourceNotFoundException"))

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK[:250]})
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    made = _wait_for(ctx, create, lambda r: r is not None, "the handler creation", 90.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s == "Active", "the handler reaching Active")
    return made["FunctionArn"]


def _post(url, verify, headers, body):
    """POST a GraphQL body; return (HTTP status, parsed JSON)."""
    resp = requests.post(url, json=body, headers=headers, verify=verify, timeout=40)
    return resp.status_code, (resp.json() if resp.content else {})


def _stored(ddb, table, item_id):
    item = ddb.get_item(TableName=table, Key={"id": {"S": item_id}}, ConsistentRead=True)
    found = item.get("Item")
    assert found is not None, f"the note is missing from DynamoDB: {item!r}"
    return {"body": found["body"]["S"], "rev": int(found["rev"]["N"])}


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """When an UpdateItem condition fails under the Custom strategy, AppSync hands the Lambda the
    stored item and applies the retry mapping it returns; a write whose condition holds never
    reaches the Lambda.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    table, table_arn = _table(ctx)
    fn_arn = _handler(ctx, _role(ctx, "lambda.amazonaws.com", []))
    ds_role = _role(ctx, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem",
                                       "dynamodb:GetItem"], "Resource": table_arn},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-cond-api-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK[:250]})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                      lambda r: r["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="notes", type="AMAZON_DYNAMODB",
                               serviceRoleArn=ds_role,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="notes"),
                             "NotFoundException"))
    for field, template in (("seed", SEED_VTL), ("edit", EDIT_VTL % fn_arn)):
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                dataSourceName="notes", requestMappingTemplate=template,
                                responseMappingTemplate=RESPONSE_VTL)
        ctx.on_cleanup(_teardown(
            lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Mutation",
                                                    fieldName=f),
            "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def gql(query, variables):
        return _post(url, ctx.http_verify, {"x-api-key": key},
                     {"query": query, "variables": variables})

    note = ctx.unique_name("n")
    seed_q = "mutation S($id: ID!, $b: String!) { seed(id: $id, body: $b) { id body rev } }"
    edit_q = ("mutation E($id: ID!, $b: String!, $r: Int!) "
              "{ edit(id: $id, body: $b, rev: $r) { id body rev } }")

    # Until the service role propagates, AppSync answers with an authorization error.
    status, seeded = _wait_for(ctx, lambda: gql(seed_q, {"id": note, "b": "first"}),
                               lambda r: r[0] == 200 and not r[1].get("errors"),
                               "the seed write succeeding", 150.0)
    assert seeded == {"data": {"seed": {"id": note, "body": "first", "rev": 1}}}, (
        f"the seed write answered {seeded!r}"
    )

    status, current = _wait_for(ctx, lambda: gql(edit_q, {"id": note, "b": "second", "r": 1}),
                                lambda r: r[0] == 200 and not r[1].get("errors"),
                                "the current-revision edit succeeding", 90.0)
    assert current == {"data": {"edit": {"id": note, "body": "second", "rev": 2}}}, (
        f"an edit whose condition holds must apply as written, untouched by the handler: "
        f"{current!r}"
    )
    assert _stored(ddb, table, note) == {"body": "second", "rev": 2}, (
        f"the current-revision edit is not what DynamoDB holds: {_stored(ddb, table, note)!r}"
    )

    status, stale = gql(edit_q, {"id": note, "b": "third", "r": 1})
    want = {"id": note, "body": "third|rebased-on-2", "rev": 3}
    assert (status, stale) == (200, {"data": {"edit": want}}), (
        f"a stale edit must be retried with the handler's mapping; got HTTP {status!r}: {stale!r}"
    )
    stored = _stored(ddb, table, note)
    assert stored == {"body": want["body"], "rev": want["rev"]}, (
        f"DynamoDB does not hold the handler's retried write: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
