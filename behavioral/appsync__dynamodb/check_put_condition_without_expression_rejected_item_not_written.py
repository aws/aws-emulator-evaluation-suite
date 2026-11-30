"""put-condition-without-expression-rejected-item-not-written."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-condition-without-expression-rejected-item-not-written"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Note { id: ID! body: String }
type Query { peek(id: ID!): Note }
type Mutation {
  writeGuarded(id: ID!, body: String!): Note
  writeHollow(id: ID!, body: String!): Note
}
"""

PEEK_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }),
           consistentRead: true };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

# Both mutations send the same PutItem; only the condition object differs.
_PUT_TEMPLATE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: util.dynamodb.toMapValues({ body: ctx.args.body }),
    condition: __CONDITION__,
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""
GUARDED_CODE = _PUT_TEMPLATE.replace(
    "__CONDITION__", "{ expression: 'attribute_not_exists(#k)', expressionNames: { '#k': 'id' } }")
HOLLOW_CODE = _PUT_TEMPLATE.replace("__CONDITION__", "{ expressionNames: { '#k': 'id' } }")

PEEK_DOC = "query P($id: ID!) { peek(id: $id) { id body } }"
GUARDED_DOC = "mutation G($id: ID!, $b: String!) { writeGuarded(id: $id, body: $b) { id body } }"
HOLLOW_DOC = "mutation H($id: ID!, $b: String!) { writeHollow(id: $id, body: $b) { id body } }"


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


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


def _budget(ctx, cap: float) -> float:
    """A wait bound under the check's remaining time, never below a floor."""
    return max(20.0, min(cap, _time_left(ctx) - 60.0))


def _until(read, done, *, budget_s: float, what: str):
    """Re-read until ``done(value)``; raise quoting the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _post(ctx, url, headers, document, variables):
    """One GraphQL request; ``(HTTP status, JSON body)``."""
    reply = requests.post(url, json={"query": document, "variables": variables},
                          headers=headers, timeout=30, verify=ctx.http_verify)
    return reply.status_code, (reply.json() if reply.content else {})


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutItem condition object with no expression is refused and writes nothing, while the
    same put whose condition carries an expression writes the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-cond-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-cond-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="item-rw", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
            "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-cond-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _until(lambda: gql.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), budget_s=_budget(ctx, 120),
                    what="schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql.create_data_source(apiId=api_id, name="notes", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for type_name, field, code in (("Query", "peek", PEEK_CODE),
                                   ("Mutation", "writeGuarded", GUARDED_CODE),
                                   ("Mutation", "writeHollow", HOLLOW_CODE)):
        gql.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                            dataSourceName="notes", code=code, runtime=js)
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": key, **route}

    # The data source role takes a while to be usable: wait for three clean reads in a row.
    seed = ctx.unique_name("seed-")
    ddb.put_item(TableName=table, Item={"id": {"S": seed}, "body": {"S": "seeded"}})
    streak: list = []

    def clean_read():
        code, body = _post(ctx, url, headers, PEEK_DOC, {"id": seed})
        ok = code == 200 and not body.get("errors") and \
            (body.get("data") or {}).get("peek") == {"id": seed, "body": "seeded"}
        streak.append(ok)
        return streak[-3:], body

    _until(clean_read, lambda r: r[0] == [True, True, True], budget_s=_budget(ctx, 180),
           what="three clean reads through the data source role")

    target = ctx.unique_name("note-")
    code, body = _post(ctx, url, headers, HOLLOW_DOC, {"id": target, "b": "hollow"})
    errors = body.get("errors") or []
    assert code == 200 and len(errors) == 1, f"writeHollow answered {code} {body!r}"
    assert body.get("data") == {"writeHollow": None}, f"writeHollow data {body.get('data')!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("Code", "Expression block '$[condition]' requires an expression"), (
        f"a condition with no expression was answered {got!r}")

    stored = ddb.get_item(TableName=table, Key={"id": {"S": target}}, ConsistentRead=True)
    assert "Item" not in stored, f"the refused put still wrote {stored.get('Item')!r}"

    code, body = _post(ctx, url, headers, GUARDED_DOC, {"id": target, "b": "guarded"})
    assert code == 200 and not body.get("errors"), f"writeGuarded failed: {code} {body!r}"
    assert body["data"]["writeGuarded"] == {"id": target, "body": "guarded"}, (
        f"writeGuarded returned {body['data']['writeGuarded']!r}")
    stored = ddb.get_item(TableName=table, Key={"id": {"S": target}}, ConsistentRead=True)
    assert stored.get("Item") == {"id": {"S": target}, "body": {"S": "guarded"}}, (
        f"after the guarded put the table holds {stored.get('Item')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
