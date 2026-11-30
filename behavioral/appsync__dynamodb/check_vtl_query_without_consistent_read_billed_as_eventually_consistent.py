"""vtl-query-without-consistent-read-billed-as-eventually-consistent."""
from __future__ import annotations

import datetime
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-query-without-consistent-read-billed-as-eventually-consistent"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Slot { owner: String! slot: String! note: String }
type Query {
  strongSlots(owner: String!): [Slot]
  plainSlots(owner: String!): [Slot]
}
schema { query: Query }
"""

QUERY_HEAD = """{
  "version": "2018-05-29",
  "operation": "Query",
  "query": {
    "expression": "#o = :o",
    "expressionNames": { "#o": "owner" },
    "expressionValues": { ":o": $util.dynamodb.toDynamoDBJson($ctx.args.owner) }
  }"""

STRONG_QUERY = QUERY_HEAD + """,
  "consistentRead": true
}"""

PLAIN_QUERY = QUERY_HEAD + """
}"""

ITEMS = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.items)"""

# One item under 4 KB: a strongly consistent Query is billed 1 read unit, an eventual one 0.5.
READS = 4
_SEEN_RETRIES = 10
_METRIC_WAIT_S = 600.0


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float, floor_s: float = 20.0) -> float:
    """Seconds a wait may take: ``cap_s`` under the check's remaining time, never below ``floor_s``."""
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))


def _make_table(ctx, ddb, name: str) -> str:
    """An on-demand table keyed by owner (hash) and slot (range); returns its ARN."""
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"},
                   {"AttributeName": "slot", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"},
                              {"AttributeName": "slot", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget(ctx, 120.0) / 2)})
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _make_role(ctx, iam, name: str, table_arns: list) -> str:
    """A role AppSync assumes, allowed only Query on the given tables; returns its ARN."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:Query"], "Resource": table_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="slot-query", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="slot-query"), "NoSuchEntity"))
    return arn


def _post(ctx, url: str, api_key: str, query: str, variables: dict) -> dict:
    """One GraphQL POST under the API key; the decoded body, or the HTTP status and raw text."""
    tls = _tls(ctx.http_verify)
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


def _until_item(ctx, call, expected: dict) -> dict:
    """``call()`` retried while the role is not yet usable or the item is not yet visible."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 1.0
    for _ in range(_SEEN_RETRIES):
        out = call()
        if out == expected or time.monotonic() > deadline:
            return out
        errors = out.get("errors") or []
        pending = errors and (errors[0].get("errorType") == "Unauthorized"
                              or "AccessDeniedException" in (errors[0].get("message") or ""))
        unseen = not errors and out.get("data") and not any(out["data"].values())
        if not (pending or unseen):
            return out
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    return out


def _read_units(cw, tables: tuple, since) -> tuple:
    """Total ConsumedReadCapacityUnits per table since ``since``, in one GetMetricData call."""
    queries = [{"Id": f"t{i}", "ReturnData": True, "MetricStat": {
        "Metric": {"Namespace": "AWS/DynamoDB", "MetricName": "ConsumedReadCapacityUnits",
                   "Dimensions": [{"Name": "TableName", "Value": name}]},
        "Period": 60, "Stat": "Sum"}} for i, name in enumerate(tables)]
    now = datetime.datetime.now(datetime.timezone.utc)
    res = cw.get_metric_data(MetricDataQueries=queries, StartTime=since,
                             EndTime=now + datetime.timedelta(minutes=2))
    sums = {r["Id"]: sum(r["Values"]) for r in res["MetricDataResults"]}
    return tuple(sums.get(f"t{i}", 0.0) for i in range(len(tables)))


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/metrics-dimensions.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics",
      "dp:endpoint", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A Query template that omits consistentRead reads eventually consistent: each read is billed
    half the read units of the same Query with consistentRead true on a twin table.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-query.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-write-operations.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    cw = ctx.client("cloudwatch")

    strong_table = ctx.unique_name("sim2real-xsvc-strong-")
    plain_table = ctx.unique_name("sim2real-xsvc-plain-")
    arns = [_make_table(ctx, ddb, strong_table), _make_table(ctx, ddb, plain_table)]
    role_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-slotq-"), arns)

    owner = ctx.unique_name("own-")
    for name in (strong_table, plain_table):
        ddb.put_item(TableName=name,
                     Item={"owner": {"S": owner}, "slot": {"S": "a"}, "note": {"S": "small"}})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-slotq-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    for source, name, field, template in (("strong", strong_table, "strongSlots", STRONG_QUERY),
                                          ("plain", plain_table, "plainSlots", PLAIN_QUERY)):
        appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                                   serviceRoleArn=role_arn,
                                   dynamodbConfig={"tableName": name, "awsRegion": ctx.region})
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName=source, requestMappingTemplate=template,
                                responseMappingTemplate=ITEMS)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    expected_items = [{"owner": owner, "slot": "a", "note": "small"}]
    queries = {field: "query Q($o: String!) { %s(owner: $o) { owner slot note } }" % field
               for field in ("strongSlots", "plainSlots")}
    for field, query in queries.items():
        # Both fields first answer with the item before the billed window opens, so an early
        # refused or empty read is never among the reads the units are compared over.
        out = _until_item(ctx, lambda q=query: _post(ctx, url, api_key, q, {"o": owner}),
                          {"data": {field: expected_items}})
        assert out == {"data": {field: expected_items}}, f"{field} answered {out!r}"

    # Read units are summed per clock minute: the billed window opens at the next minute.
    now = datetime.datetime.now(datetime.timezone.utc)
    since = now.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    time.sleep((since - now).total_seconds() + 3.0)
    for field, query in queries.items():
        for _ in range(READS):
            out = _post(ctx, url, api_key, query, {"o": owner})
            assert out == {"data": {field: expected_items}}, f"{field} answered {out!r}"

    expected = (READS * 1.0, READS * 0.5)
    deadline = time.monotonic() + _budget(ctx, _METRIC_WAIT_S)
    delay = 2.0
    while True:
        seen = _read_units(cw, (strong_table, plain_table), since)
        if seen == expected:
            break
        assert seen[0] <= expected[0] and seen[1] <= expected[1], (
            f"read units (consistentRead true, omitted) reached {seen!r}, past {expected!r}")
        assert time.monotonic() < deadline, (
            f"read units (consistentRead true, omitted) were {seen!r}, expected {expected!r} "
            f"for {READS} single-item Query reads on each table")
        # Datapoints land at minute granularity, so the reads back off.
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
