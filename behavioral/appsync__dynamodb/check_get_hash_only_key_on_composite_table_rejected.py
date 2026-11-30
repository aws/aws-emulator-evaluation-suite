"""get-hash-only-key-on-composite-table-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-hash-only-key-on-composite-table-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query }
type Entry { pk: ID! sk: String note: String }
type Query {
  flatByPk(pk: ID!): Entry
  layeredByPk(pk: ID!): Entry
  layeredByPair(pk: ID!, sk: String!): Entry
}
"""

# One request handler, attached to both tables: a key naming the partition key alone.
PK_ONLY_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ pk: ctx.args.pk }),
           consistentRead: true };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

PAIR_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const { pk, sk } = ctx.args;
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ pk, sk }),
           consistentRead: true };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

FLAT_DOC = "query F($pk: ID!) { flatByPk(pk: $pk) { pk note } }"
LAYERED_DOC = "query L($pk: ID!) { layeredByPk(pk: $pk) { pk sk note } }"
PAIR_DOC = "query P($pk: ID!, $sk: String!) { layeredByPair(pk: $pk, sk: $sk) { pk sk note } }"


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
    return max(20.0, min(cap, (ctx.time_left() or 300.0) - 60.0))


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


def _dynamodb_parts(message: str):
    """``(DynamoDB message, {field: value})`` from AppSync's '<message> (Service: .., ..)' form."""
    head, sep, rest = message.partition(" (Service: ")
    if not sep:
        return message, {}
    fields = {}
    for part in ("Service: " + rest[:rest.find(")")]).split(", "):
        name, _, value = part.partition(": ")
        fields[name] = value
    return head, fields


def _make_table(ctx, ddb, prefix, attrs):
    """An on-demand table keyed by ``attrs`` (name, key type); its delete is registered."""
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": a, "KeyType": k} for a, k in attrs],
        AttributeDefinitions=[{"AttributeName": a, "AttributeType": "S"} for a, _ in attrs],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name),
                             "ResourceNotFoundException"))
    return name, arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A GetItem key naming only the hash key reads a hash-only table, but on a table that also
    has a sort key the same key is refused and no item comes back; the full key pair reads it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-getitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")

    flat, flat_arn = _make_table(ctx, ddb, "sim2real-xsvc-gkflat-", [("pk", "HASH")])
    layered, layered_arn = _make_table(ctx, ddb, "sim2real-xsvc-gklay-",
                                       [("pk", "HASH"), ("sk", "RANGE")])
    for name in (flat, layered):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-gk-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="item-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:GetItem",
            "Resource": [flat_arn, layered_arn]}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-gk-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _until(lambda: gql.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), budget_s=_budget(ctx, 120),
                    what="schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    for source, table in (("flat", flat), ("layered", layered)):
        gql.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for field, source, code in (("flatByPk", "flat", PK_ONLY_CODE),
                                ("layeredByPk", "layered", PK_ONLY_CODE),
                                ("layeredByPair", "layered", PAIR_CODE)):
        gql.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                            dataSourceName=source, code=code, runtime=js)
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": key, **route}

    pk = ctx.unique_name("entry-")
    ddb.put_item(TableName=flat, Item={"pk": {"S": pk}, "note": {"S": "flat"}})
    ddb.put_item(TableName=layered,
                 Item={"pk": {"S": pk}, "sk": {"S": "only"}, "note": {"S": "layered"}})

    # The data source role takes a while to be usable: wait for three clean reads in a row.
    streak: list = []

    def clean_reads():
        a = _post(ctx, url, headers, FLAT_DOC, {"pk": pk})
        b = _post(ctx, url, headers, PAIR_DOC, {"pk": pk, "sk": "only"})
        ok = all(code == 200 and not body.get("errors") for code, body in (a, b))
        streak.append(ok)
        return streak[-3:], a, b

    _, flat_read, pair_read = _until(clean_reads, lambda r: r[0] == [True, True, True],
                                     budget_s=_budget(ctx, 180),
                                     what="three clean reads through the data source role")
    assert flat_read[1]["data"]["flatByPk"] == {"pk": pk, "note": "flat"}, (
        f"the hash-only key on the hash-only table read {flat_read[1]['data']!r}")
    assert pair_read[1]["data"]["layeredByPair"] == {"pk": pk, "sk": "only", "note": "layered"}, (
        f"the full key pair on the composite table read {pair_read[1]['data']!r}")

    code, body = _post(ctx, url, headers, LAYERED_DOC, {"pk": pk})
    errors = body.get("errors") or []
    assert code == 200 and len(errors) == 1, f"layeredByPk answered {code} {body!r}"
    assert body.get("data") == {"layeredByPk": None}, (
        f"the refused read still returned data {body.get('data')!r}")
    head, fields = _dynamodb_parts(errors[0].get("message") or "")
    assert errors[0].get("errorType") == "DynamoDB:DynamoDbException", (
        f"a hash-only key on the composite table gave errorType {errors[0].get('errorType')!r}")
    assert head == "The provided key element does not match the schema", (
        f"a hash-only key on the composite table was refused with {head!r}")
    assert (fields.get("Service"), fields.get("Status Code")) == ("DynamoDb", "400"), (
        f"the refusal was attributed to {fields!r}, expected DynamoDb with status 400")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
