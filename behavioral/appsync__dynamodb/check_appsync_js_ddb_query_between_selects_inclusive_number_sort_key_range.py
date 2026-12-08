"""appsync-js-ddb-query-between-selects-inclusive-number-sort-key-range."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-ddb-query-between-selects-inclusive-number-sort-key-range"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SDL = """
type Reading { station: String! tick: Int! level: String }
type Query { window(station: String!, low: Int!, high: Int!): [Reading] }
schema { query: Query }
"""

_CODE = """
import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return ddb.query({
    query: { station: { eq: ctx.args.station }, tick: { between: [ctx.args.low, ctx.args.high] } },
    consistentRead: true,
  });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.items;
}
"""

_TICKS = range(1, 8)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, want: float) -> float:
    """``want`` seconds, shortened to fit the time the runner still gives the check."""
    left = ctx.time_left()
    return want if left is None else max(15.0, min(want, left - 40.0))


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _ask(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """POST one GraphQL operation with the API key and return the decoded body."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    return resp.json()


def _refused_role(error: dict) -> bool:
    """True for the answers a just-created data source role gets until IAM has propagated it."""
    message = error.get("message") or ""
    return (error.get("errorType") == "Unauthorized" or "not authorized to perform" in message
            or message.startswith("The security token included in the request is invalid"))


def _ask_once_role_works(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """A resolver call repeated, at most 10 times, while the new data source role is refused;
    that answer can recur after a success."""
    delay = 2.0
    for _ in range(10):
        body = _ask(ctx, url, key, query, variables)
        errors = body.get("errors") or []
        if not any(_refused_role(e) for e in errors):
            return body
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"the data source role never became usable; last answer {body!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ddb.query() with a sort-key between condition runs a DynamoDB Query that returns the
    partition's items whose sort key lies inside both bounds, bounds included, in ascending order.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-query.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-ticks-")
    created = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "station", "AttributeType": "S"},
                              {"AttributeName": "tick", "AttributeType": "N"}],
        KeySchema=[{"AttributeName": "station", "KeyType": "HASH"},
                   {"AttributeName": "tick", "KeyType": "RANGE"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    table_arn = created["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-ticks-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="query-ticks", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Query"], "Resource": table_arn}]}))

    station, neighbour = ctx.unique_name("st-"), ctx.unique_name("nb-")
    for tick in _TICKS:
        ddb.put_item(TableName=table, Item={"station": {"S": station}, "tick": {"N": str(tick)},
                                            "level": {"S": f"level-{tick}"}})
    for tick in (2, 3, 4):
        ddb.put_item(TableName=table, Item={"station": {"S": neighbour}, "tick": {"N": str(tick)},
                                            "level": {"S": "elsewhere"}})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-ticks-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            break
        if status["status"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"the schema did not reach SUCCESS: {status!r}")
        time.sleep(2)

    appsync.create_data_source(apiId=api_id, name="ticks", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="window",
                            dataSourceName="ticks", kind="UNIT", runtime=_RUNTIME, code=_CODE)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    op = ("query W($s: String!, $lo: Int!, $hi: Int!) "
          "{ window(station: $s, low: $lo, high: $hi) { station tick level } }")
    low, high = 2, 5
    body = _ask_once_role_works(ctx, url, key, op, {"s": station, "lo": low, "hi": high})
    assert not body.get("errors"), f"the between query answered errors: {body!r}"
    rows = body["data"]["window"]
    want = [{"station": station, "tick": t, "level": f"level-{t}"}
            for t in _TICKS if low <= t <= high]
    assert rows == want, f"between {low} and {high} returned {rows!r}, expected {want!r}"

    direct = ddb.query(
        TableName=table, ConsistentRead=True,
        KeyConditionExpression="station = :s AND tick BETWEEN :lo AND :hi",
        ExpressionAttributeValues={":s": {"S": station}, ":lo": {"N": str(low)},
                                   ":hi": {"N": str(high)}})["Items"]
    direct_ticks = [int(item["tick"]["N"]) for item in direct]
    assert direct_ticks == [r["tick"] for r in rows], (
        f"DynamoDB's own Query holds ticks {direct_ticks!r}; the resolver returned "
        f"{[r['tick'] for r in rows]!r}")

    single = _ask_once_role_works(ctx, url, key, op, {"s": station, "lo": 6, "hi": 6})
    assert single == {"data": {"window": [{"station": station, "tick": 6, "level": "level-6"}]}}, (
        f"equal bounds 6..6 answered {single!r}, expected the one item at tick 6")

    outside = _ask_once_role_works(ctx, url, key, op, {"s": neighbour, "lo": 5, "hi": 9})
    assert outside == {"data": {"window": []}}, (
        f"a range above every stored tick of the neighbour partition answered {outside!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
