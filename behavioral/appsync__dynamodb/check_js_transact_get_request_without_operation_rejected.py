"""js-transact-get-request-without-operation-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-transact-get-request-without-operation-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

TYPES = """
type Query {
  pairNamed(left: ID!, right: ID!): AWSJSON
  pairUnnamed(left: ID!, right: ID!): AWSJSON
}
schema { query: Query }
"""


def _resolver_code(table: str, with_operation: bool) -> str:
    """A JS resolver reading two seats by key in one transaction, with or without its operation."""
    head = "operation: 'TransactGetItems'," if with_operation else ""
    return """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const seat = (id) => ({ table: '%s', key: util.dynamodb.toMapValues({ seat: id }) });
  return {
    %s
    transactItems: [seat(ctx.args.left), seat(ctx.args.right)],
  };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
""" % (table, head)


def _teardown(undo, *gone):
    """Run ``undo`` at cleanup; any code but the resource's own not-found ones raises."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _until(ctx, want_s):
    """A deadline ``want_s`` from now, never past what the check has left."""
    left = ctx.time_left()
    if left is not None:
        want_s = max(10.0, min(want_s, left - 40.0))
    return time.monotonic() + want_s


def _ask(ctx, url, key, field, left, right):
    """One API-key GraphQL query for ``field``; the decoded body."""
    doc = "query Q($l: ID!, $r: ID!) { %s(left: $l, right: $r) }" % field
    resp = requests.post(url, json={"query": doc, "variables": {"l": left, "r": right}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"{field} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _ask_through_new_role(ctx, url, key, field, left, right):
    """The first query, repeated with backoff while AppSync cannot yet assume the fresh role."""
    until = _until(ctx, 120.0)
    pause = 1.0
    for _ in range(10):
        body = _ask(ctx, url, key, field, left, right)
        words = " ".join(e.get("message") or "" for e in body.get("errors") or [])
        if not any(w in words for w in ("assume", "not authorized", "security token")):
            return body
        assert time.monotonic() < until, f"the data source role never became usable: {body!r}"
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"the data source role never became usable: {body!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's TransactGetItems request needs its operation member: one without it is
    refused with no items returned, while the same request naming TransactGetItems reads both seats.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-seat-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "seat", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "seat", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.put_item(TableName=table, Item={"seat": {"S": "row4-c"}, "holder": {"S": "Ines"},
                                        "fare": {"N": "62"}})
    ddb.put_item(TableName=table, Item={"seat": {"S": "row9-f"}, "holder": {"S": "Tomas"},
                                        "fare": {"N": "48"}})

    role = ctx.unique_name("sim2real-xsvc-seatrole-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-seats", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-seats"), "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-seatapi-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=TYPES.encode())
    until = _until(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < until, f"schema creation was still {state!r} at the deadline"
        time.sleep(2)
    assert state == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="seats", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, named in (("pairNamed", True), ("pairUnnamed", False)):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="seats", code=_resolver_code(table, named),
                                runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])
    both = [{"seat": "row9-f", "holder": "Tomas", "fare": 48},
            {"seat": "row4-c", "holder": "Ines", "fare": 62}]

    # Control: the request naming its operation reads both seats in request order.
    body = _ask_through_new_role(ctx, url, key, "pairNamed", "row9-f", "row4-c")
    assert not body.get("errors"), f"the TransactGetItems request was refused: {body!r}"
    assert json.loads(body["data"]["pairNamed"]) == both, (
        f"the named request read {body['data']['pairNamed']!r}, expected {both!r}")

    body = _ask(ctx, url, key, "pairUnnamed", "row9-f", "row4-c")
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the request without operation carried {len(errors)} errors: {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("Code", "Value for field '$[operation]' not found.", ["pairUnnamed"])
    assert got == want, f"the request without operation was refused as {got!r}, expected {want!r}"
    assert body.get("data") == {"pairUnnamed": None}, (
        f"the refused request still returned seats: {body.get('data')!r}")

    # The refusal leaves the data and the named resolver as they were.
    stored = ddb.get_item(TableName=table, Key={"seat": {"S": "row4-c"}},
                          ConsistentRead=True).get("Item")
    assert stored == {"seat": {"S": "row4-c"}, "holder": {"S": "Ines"}, "fare": {"N": "62"}}, (
        f"after the refusal the seat reads {stored!r}")
    body = _ask(ctx, url, key, "pairNamed", "row4-c", "row9-f")
    assert not body.get("errors") and json.loads(body["data"]["pairNamed"]) == both[::-1], (
        f"after the refusal the named request answered {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
