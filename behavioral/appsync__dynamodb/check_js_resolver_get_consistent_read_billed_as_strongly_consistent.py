"""js-resolver-get-consistent-read-billed-as-strongly-consistent."""
from __future__ import annotations

import datetime
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-get-consistent-read-billed-as-strongly-consistent"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Note { id: ID! body: String }
type Query {
  strongNote(id: ID!): Note
  looseNote(id: ID!): Note
}
type Mutation {
  strongPut(id: ID!, body: String!): Note
  loosePut(id: ID!, body: String!): Note
}
schema { query: Query mutation: Mutation }
"""

STRONG_READ = """
import { get } from '@aws-appsync/utils/dynamodb';
export function request(ctx) { return get({ key: { id: ctx.args.id }, consistentRead: true }); }
export function response(ctx) { return ctx.result; }
"""

LOOSE_READ = """
import { get } from '@aws-appsync/utils/dynamodb';
export function request(ctx) { return get({ key: { id: ctx.args.id } }); }
export function response(ctx) { return ctx.result; }
"""

PUT = """
import { put } from '@aws-appsync/utils/dynamodb';
export function request(ctx) { return put({ key: { id: ctx.args.id }, item: { body: ctx.args.body } }); }
export function response(ctx) { return ctx.result; }
"""

READS = 4
# A read of an item up to 4 KB costs one read unit strongly consistent and half a unit otherwise.
STRONG_UNITS = 1.0
LOOSE_UNITS = 0.5
_METRIC_WAIT_S = 600  # DynamoDB publishes request metrics a few minutes after the requests
_HOLD_S = 30


def _consumed(cw, tables, since):
    """Sum of ConsumedReadCapacityUnits per table since ``since``, from one GetMetricData call."""
    queries = [{
        "Id": f"t{i}", "ReturnData": True,
        "MetricStat": {"Stat": "Sum", "Period": 60, "Metric": {
            "Namespace": "AWS/DynamoDB", "MetricName": "ConsumedReadCapacityUnits",
            "Dimensions": [{"Name": "TableName", "Value": name}]}},
    } for i, name in enumerate(tables)]
    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
    results = cw.get_metric_data(MetricDataQueries=queries, StartTime=since, EndTime=end)["MetricDataResults"]
    by_id = {r["Id"]: sum(r["Values"]) for r in results}
    return tuple(by_id.get(f"t{i}", 0.0) for i in range(len(tables)))


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _until(probe, ok, budget_s, what):
    """Read ``probe`` until ``ok`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last saw {value!r}")
        time.sleep(2)


def _gql(ctx, url, document, variables):
    """POST a SigV4-signed GraphQL document; ``(status, body)`` with HTTP errors as results."""
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    payload = json.dumps({"query": document, "variables": variables})
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    http = urllib.request.Request(url, data=payload.encode(), method="POST",
                                  headers=dict(req.headers.items()))
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(http, timeout=30, context=tls) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _resolve(ctx, url, document, variables):
    """``_gql`` retried, at most 10 times, while AppSync cannot yet assume the new data source role.

    A refused role assumption reaches no table, so the retry cannot apply an update twice.
    """
    delay = 1.0
    for _ in range(10):
        status, body = _gql(ctx, url, document, variables)
        errors = body.get("errors") or []
        if not any(e.get("errorType") == "Unauthorized"
                   and str(e.get("message", "")).startswith("Unable to assume role")
                   for e in errors):
            return status, body
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"AppSync could not assume the data source role after 10 tries: {body!r}")


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _stand_up(ctx, *, prefix, schema, sources, resolvers, actions):
    """Tables, one AppSync role over them, an AWS_IAM GraphQL API, its data sources and resolvers.

    ``sources`` maps a data source name to its table; returns ``{source: (table, arn)}`` and the
    published GraphQL URL. Every create registers its delete before the next create.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql_api = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    tables = {}
    for source in sources:
        name = ctx.unique_name(f"sim2real-xsvc-{prefix}-")
        arn = ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            Tags=tag_list,
        )["TableDescription"]["TableArn"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_table(ddb, n), "ResourceNotFoundException"))
        tables[source] = (name, arn)
    for name, _ in tables.values():
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name(f"sim2real-xsvc-{prefix}-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="table-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": actions,
            "Resource": [arn for _, arn in tables.values()]}]}))

    api = gql_api.create_graphql_api(name=ctx.unique_name(f"sim2real-xsvc-{prefix}-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql_api.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql_api.start_schema_creation(apiId=api_id, definition=schema.encode())
    status = _until(lambda: gql_api.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), 120, "schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    for source, (name, _) in tables.items():
        gql_api.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                                   serviceRoleArn=role_arn,
                                   dynamodbConfig={"tableName": name, "awsRegion": ctx.region})
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for type_name, field, source, code in resolvers:
        gql_api.create_resolver(apiId=api_id, typeName=type_name, fieldName=field, kind="UNIT",
                                dataSourceName=source, runtime=runtime, code=code)
    url, _ = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    return tables, url


def _warm(ctx, url, document, variables, field):
    """Answer of the third consecutive call whose ``field`` is non-null with no error.

    While the new role propagates a resolver can also answer null with no error, so the graded
    calls are sent only after three good answers in a row.
    """
    streak = []

    def _try():
        status, body = _resolve(ctx, url, document, variables())
        good = status == 200 and not body.get("errors") and (body.get("data") or {}).get(field)
        streak[:] = streak + [body] if good else []
        return len(streak)

    _until(_try, lambda n: n >= 3, 150, f"three consecutive non-null {field} answers")
    return streak[-1]



@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:metrics",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetInput consistentRead: true makes AppSync's GetItem strongly consistent: each read is billed
    one read unit, twice what the same read without it costs on a twin table.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/CostOptimization_TableUsagePatterns.html
    """
    ddb = ctx.client("dynamodb")
    cw = ctx.client("cloudwatch")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    tables, url = _stand_up(
        ctx, prefix="cread", schema=SCHEMA, sources={"strong": None, "loose": None},
        resolvers=[("Query", "strongNote", "strong", STRONG_READ),
                   ("Query", "looseNote", "loose", LOOSE_READ),
                   ("Mutation", "strongPut", "strong", PUT),
                   ("Mutation", "loosePut", "loose", PUT)],
        actions=["dynamodb:GetItem", "dynamodb:PutItem"])
    strong_table, loose_table = tables["strong"][0], tables["loose"][0]

    note_id = ctx.unique_name("note-")
    body = f"body-{note_id}"
    for name in (strong_table, loose_table):
        ddb.put_item(TableName=name, Item={"id": {"S": note_id}, "body": {"S": body}})

    # Warm both data sources with writes only, so no read but the graded ones is billed.
    put = "mutation P($id: ID!, $b: String!) { %s(id: $id, body: $b) { id } }"
    for field in ("strongPut", "loosePut"):
        _warm(ctx, url, put % field, lambda: {"id": ctx.unique_name("warm-"), "b": "w"}, field)

    get = "query G($id: ID!) { %s(id: $id) { id body } }"
    for field in ("strongNote", "looseNote"):
        for _ in range(READS):
            code, got = _resolve(ctx, url, get % field, {"id": note_id})
            assert code == 200 and not got.get("errors"), f"{field} answered {code}: {got!r}"
            assert got["data"][field] == {"id": note_id, "body": body}, f"{field} returned {got!r}"

    expected = (READS * STRONG_UNITS, READS * LOOSE_UNITS)
    left = ctx.time_left()
    wait_s = _METRIC_WAIT_S if left is None else max(1.0, min(_METRIC_WAIT_S, left - _HOLD_S - 10))
    deadline = time.monotonic() + wait_s
    delay = 2.0
    while True:
        seen = _consumed(cw, (strong_table, loose_table), since)
        if seen == expected:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"read units (consistentRead true, omitted) were {seen!r} after {wait_s:.0f}s, "
                f"expected {expected!r} for {READS} reads each")
        time.sleep(delay)
        # Datapoints arrive at minute granularity, so the reads back off instead of hammering.
        delay = min(delay * 2, 20.0)
    hold_until = time.monotonic() + _HOLD_S
    while time.monotonic() < hold_until:
        time.sleep(2)
        seen = _consumed(cw, (strong_table, loose_table), since)
        assert seen == expected, f"read units reached {expected!r} and then moved to {seen!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
