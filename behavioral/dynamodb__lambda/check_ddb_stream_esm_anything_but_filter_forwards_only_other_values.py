"""ddb-stream-esm-anything-but-filter-forwards-only-other-values."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-stream-esm-anything-but-filter-forwards-only-other-values"
GROUP = "event-filtering"
SERVICES = ["dynamodb", "lambda"]

# Each item written to the source table, and whether the anything-but pattern lets it through.
_ITEMS = [
    ("open-one", {"status": {"S": "open"}}, True),
    ("archived-lower", {"status": {"S": "archived"}}, False),
    ("deleted-lower", {"status": {"S": "deleted"}}, False),
    ("archived-capital", {"status": {"S": "Archived"}}, True),
    ("status-absent", {"note": {"S": "archived"}}, False),
    ("status-number", {"status": {"N": "7"}}, False),
]
_FIRST = "pending-first"
_LAST = "pending-last"

_PATTERN = {"dynamodb": {"NewImage": {"status": {"S": [{"anything-but": ["archived", "deleted"]}]}}}}

_HANDLER = """
import os
import boto3

seen = boto3.client("dynamodb")


def handler(event, context):
    for rec in event["Records"]:
        key = rec["dynamodb"]["Keys"]["pk"]["S"]
        seen.put_item(TableName=os.environ["SEEN"], Item={
            "pk": {"S": key + "/" + rec["eventName"]}, "src": {"S": key}})
    return {"records": len(event["Records"])}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _until(ctx, read, ok, label: str, limit_s: float = 120.0, step_s: float = 2.0):
    """Read until ``ok(value)``, bounded by ``limit_s`` and the time the runner leaves."""
    left = ctx.time_left()
    budget = min(limit_s, left - 20) if left is not None else limit_s
    end = time.monotonic() + max(budget, 5.0)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"gave up waiting for {label}; last read {value!r}")
        time.sleep(step_s)


def _table(ctx, ddb, prefix: str, stream: bool) -> dict:
    name = ctx.unique_name(prefix)
    spec = {"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"} if stream else {
        "StreamEnabled": False}
    desc = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        StreamSpecification=spec, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return {"name": name, "arn": desc["TableArn"],
            "stream": desc.get("LatestStreamArn")}


def _function_role(ctx, iam, source: dict, seen: dict) -> str:
    """A role that reads the source stream and writes the record table, and has no logs: grant."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source["stream"],
         "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords",
                    "dynamodb:GetShardIterator"]},
        {"Effect": "Allow", "Resource": "*", "Action": "dynamodb:ListStreams"},
        {"Effect": "Allow", "Resource": seen["arn"], "Action": "dynamodb:PutItem"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="stream-reader", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-reader"), "NoSuchEntity"))
    return arn


def _code() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", _HANDLER)
    return out.getvalue()


def _create_function(ctx, lam, logs, role_arn: str, seen: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _code()}, Timeout=30, MemorySize=128,
                Environment={"Variables": {"SEEN": seen["name"]}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A fresh role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _remove_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so the function and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def state():
        try:
            return lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _until(ctx, state, lambda s: s is None, f"mapping {uuid} to be deleted", limit_s=90)


def _create_mapping(ctx, lam, fn: str, stream_arn: str) -> str:
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON",
                BatchSize=10, FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # The stream permissions of a fresh role reach Lambda only after IAM propagation.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _remove_mapping(ctx, lam, uuid))
    _until(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
           lambda s: s == "Enabled", f"mapping {uuid} to be Enabled")
    return uuid


def _forwarded(ddb, seen: dict) -> list:
    """Every (key, eventName) the function recorded, read consistently from the record table."""
    rows = []
    for page in ddb.get_paginator("scan").paginate(TableName=seen["name"], ConsistentRead=True):
        rows.extend(tuple(item["pk"]["S"].split("/", 1)) for item in page["Items"])
    return sorted(rows)


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A stream mapping filtered on anything-but a list of strings invokes for every other value,
    case-exact, and never for a listed value, an absent attribute or a value of another type.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-ddb-filtering.html
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    source = _table(ctx, ddb, "sim2real-xsvc-src-", stream=True)
    seen = _table(ctx, ddb, "sim2real-xsvc-seen-", stream=False)
    role_arn = _function_role(ctx, ctx.client("iam"), source, seen)
    fn = _create_function(ctx, lam, ctx.client("logs"), role_arn, seen)
    uuid = _create_mapping(ctx, lam, fn, source["stream"])

    # A first matching insert brings the mapping's poller up before the graded records are written.
    ddb.put_item(TableName=source["name"], Item={"pk": {"S": _FIRST}, "status": {"S": "pending"}})
    _until(ctx, lambda: _forwarded(ddb, seen), lambda r: (_FIRST, "INSERT") in r,
           "the first matching insert to reach the function", limit_s=180)

    for key, attrs, _ in _ITEMS:
        ddb.put_item(TableName=source["name"], Item={"pk": {"S": key}, **attrs})
    put_last = time.monotonic()
    ddb.put_item(TableName=source["name"], Item={"pk": {"S": _LAST}, "status": {"S": "pending"}})

    rows = _until(ctx, lambda: _forwarded(ddb, seen), lambda r: (_LAST, "INSERT") in r,
                  "the last matching insert to reach the function", limit_s=120)
    latency = time.monotonic() - put_last
    # Hold the read open after the last match so a late non-matching record is seen and quoted.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        time.sleep(2)
        rows = _forwarded(ddb, seen)

    want = sorted([(k, "INSERT") for k, _, keep in _ITEMS if keep]
                  + [(_FIRST, "INSERT"), (_LAST, "INSERT")])
    blocked = sorted(k for k, _, keep in _ITEMS if not keep)
    leaked = sorted(k for k, _ in rows if k in blocked)
    assert leaked == [], f"records the filter excludes reached the function: {leaked!r}"
    assert rows == want, f"the function received {rows!r}; the anything-but filter allows {want!r}"

    stored = lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"]
    assert [json.loads(f["Pattern"]) for f in stored] == [_PATTERN], (
        f"the mapping holds filters {stored!r}, not the pattern it was created with"
    )
    _remove_mapping(ctx, lam, uuid)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
