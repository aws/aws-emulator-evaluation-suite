"""js-scan-without-consistent-read-billed-half-a-strong-scan."""
from __future__ import annotations

import datetime
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-scan-without-consistent-read-billed-half-a-strong-scan"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

SDL = """
type Crate { bin: ID! label: String }
type Query { looseScan: [Crate] strictScan: [Crate] }
schema { query: Query }
"""

LOOSE_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { operation: 'Scan' };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
"""

STRICT_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { operation: 'Scan', consistentRead: true };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
"""

SCANS = 4


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _until(ctx, cap_s):
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 45.0))
    return time.monotonic() + span


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _gql(ctx, url, api_key, query):
    """One API-key GraphQL POST; the decoded body, or the HTTP status and text on an HTTP error."""
    data = json.dumps({"query": query}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "content-type": "application/json", "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return {"http_status": exc.code, "text": exc.read().decode(errors="replace")[:400]}


def _role_not_ready(body):
    words = " ".join(str(e.get("message", "")) for e in body.get("errors") or [])
    return ("assume role" in words or "not authorized to perform" in words
            or "security token" in words)


def _first_call(ctx, url, api_key, query):
    """The first request through the fresh data source role, retried while that role propagates."""
    end = _until(ctx, 120.0)
    pause = 2.0
    body = {}
    for _ in range(10):
        body = _gql(ctx, url, api_key, query)
        if not _role_not_ready(body) or time.monotonic() >= end:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _table(ctx, ddb, prefix):
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "bin", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "bin", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name),
                             "ResourceNotFoundException"))
    return name


def _scan_price(ddb, table):
    """(eventual, strong) read units one direct Scan of ``table`` consumes; strong is twice eventual."""
    units = []
    for consistent in (False, True):
        out = ddb.scan(TableName=table, ConsistentRead=consistent, ReturnConsumedCapacity="TOTAL")
        assert out["Count"] == 1, f"a direct Scan of the one-item table counted {out['Count']!r}"
        units.append(out["ConsumedCapacity"]["CapacityUnits"])
    assert units[0] > 0 and units[1] == 2 * units[0], (
        f"direct Scans consumed (eventual, strong) {tuple(units)!r} read units")
    return tuple(units)


def _read_units(cw, tables, since, until):
    """Summed ConsumedReadCapacityUnits per table over [since, until], in one GetMetricData call."""
    queries = [{
        "Id": f"t{i}", "ReturnData": True,
        "MetricStat": {"Stat": "Sum", "Period": 60, "Metric": {
            "Namespace": "AWS/DynamoDB", "MetricName": "ConsumedReadCapacityUnits",
            "Dimensions": [{"Name": "TableName", "Value": name}]}},
    } for i, name in enumerate(tables)]
    out = cw.get_metric_data(MetricDataQueries=queries, StartTime=since, EndTime=until)
    sums = {r["Id"]: sum(r["Values"]) for r in out["MetricDataResults"]}
    return tuple(sums.get(f"t{i}", 0.0) for i in range(len(tables)))


def _schema(ctx, appsync, api_id):
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    end = _until(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < end, f"schema creation did not finish: {status!r}"
        time.sleep(2)
    assert status["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended as {status!r}"


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/metrics-dimensions.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics",
      "dp:endpoint", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A JS Scan request that omits consistentRead reads eventually consistent: each one is billed
    what a direct eventual Scan of its table costs, half a strong one, unlike its consistent twin.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-write-operations.html
    """
    appsync, ddb = ctx.client("appsync"), ctx.client("dynamodb")
    iam, cw = ctx.client("iam"), ctx.client("cloudwatch")

    loose_table = _table(ctx, ddb, "sim2real-xsvc-loosecrate-")
    strict_table = _table(ctx, ddb, "sim2real-xsvc-strictcrate-")
    arns = []
    for name in (loose_table, strict_table):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})
        arns.append(ddb.describe_table(TableName=name)["Table"]["TableArn"])
        ddb.put_item(TableName=name, Item={"bin": {"S": "b-1"}, "label": {"S": "washers"}})

    role = ctx.unique_name("sim2real-xsvc-crateds-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="crate-scans", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Scan", "Resource": arns}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="crate-scans"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-crateapi-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    _schema(ctx, appsync, api_id)
    for source, table, field, code in (("loose", loose_table, "looseScan", LOOSE_CODE),
                                       ("strict", strict_table, "strictScan", STRICT_CODE)):
        appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                                   serviceRoleArn=role_arn,
                                   dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName=source, runtime=RUNTIME, code=code)
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    # A Scan's cost depends on the table's partitions, so each table's own direct Scans price it.
    priced = {name: _scan_price(ddb, name) for name in (loose_table, strict_table)}
    crates = [{"bin": "b-1", "label": "washers"}]
    for field in ("looseScan", "strictScan"):
        query = "{ %s { bin label } }" % field
        body = _first_call(ctx, url, api_key, query)
        assert body == {"data": {field: crates}}, f"the first {field} answered {body!r}"
        for _ in range(SCANS - 1):
            body = _gql(ctx, url, api_key, query)
            assert body == {"data": {field: crates}}, f"a repeated {field} answered {body!r}"

    loose_e, loose_s = priced[loose_table]
    strict_e, strict_s = priced[strict_table]
    expected = (loose_e + loose_s + SCANS * loose_e, strict_e + strict_s + SCANS * strict_s)
    end = _until(ctx, 600.0)
    pause = 2.0
    last = None
    while True:
        until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
        seen = _read_units(cw, (loose_table, strict_table), since, until)
        # Both totals reached and unchanged across two reads: every datapoint has landed.
        if seen == last and seen[0] >= expected[0] and seen[1] >= expected[1]:
            break
        last = seen
        assert time.monotonic() < end, (
            f"read units (consistentRead omitted, true) were {seen!r}, expected {expected!r}")
        # poll-interval: datapoints land about once a minute, so the poll backs off from 2 s.
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert seen == expected, (
        f"read units (consistentRead omitted, true) were {seen!r}, expected {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
