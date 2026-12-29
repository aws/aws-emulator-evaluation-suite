"""keys-only-stream-esm-anything-but-key-filter-drops-every-event-of-excluded-keys."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keys-only-stream-esm-anything-but-key-filter-drops-every-event-of-excluded-keys"
GROUP = "event-filtering"
SERVICES = ["dynamodb", "lambda"]

_EXCLUDED = ["skip-alpha", "skip-beta"]
_KEPT = ["take-one", "take-two"]
_WARM = "take-warm"
_TAIL = "take-tail"
_EVENTS = ("INSERT", "MODIFY", "REMOVE")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

# The key filter applies to every record type, REMOVE included, because a keys-only stream
# record carries the key under dynamodb.Keys whatever the event.
_FILTER = {"dynamodb": {"Keys": {"pk": {"S": [{"anything-but": _EXCLUDED}]}}}}

_SOURCE = """
import os
import boto3

ddb = boto3.client("dynamodb")


def handler(event, context):
    for record in event["Records"]:
        pk = record["dynamodb"]["Keys"]["pk"]["S"]
        ddb.put_item(TableName=os.environ["SINK"], Item={
            "pk": {"S": pk + "#" + record["eventName"]}})
    return len(event["Records"])
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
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


def _wait_for(ctx, probe, what: str, cap_s: float):
    """Poll ``probe()`` until it returns something truthy; raise when the deadline passes."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {cap:.0f}s waiting for {what}")
        time.sleep(2.0)


def _retry_propagation(call, *, attempts: int = 10):
    """Retry ``call`` while a new role's grants are refused as an invalid parameter."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or n == attempts - 1:
                raise
            time.sleep(min(1.5 * 2 ** n, 12.0))
    raise AssertionError("unreachable")


def _new_table(ctx, ddb, prefix: str, view: str | None) -> dict:
    """An on-demand table keyed by string ``pk``, with a stream of ``view`` when given."""
    name = ctx.unique_name(prefix)
    stream = {"StreamEnabled": True, "StreamViewType": view} if view else {"StreamEnabled": False}
    created = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification=stream,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]

    def remove(n=name) -> None:
        ddb.delete_table(TableName=n)
        ddb.get_waiter("table_not_exists").wait(
            TableName=n, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ctx.on_cleanup(_teardown(remove, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = created["TableArn"]
    table_arn = rf"arn:[^:]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(name)}"
    assert re.fullmatch(table_arn, arn), f"CreateTable returned table ARN {arn!r}"
    stream = created.get("LatestStreamArn")
    if view:
        assert re.fullmatch(table_arn + r"/stream/[^/]+", stream or ""), (
            f"CreateTable returned stream ARN {stream!r}"
        )
    return {"name": name, "arn": arn, "stream": stream}


def _sink_keys(ddb, sink: str) -> set:
    """Every ``key#event`` the function wrote, from consistent scans of the sink table."""
    found = set()
    for page in ddb.get_paginator("scan").paginate(TableName=sink, ConsistentRead=True):
        found.update(item["pk"]["S"] for item in page["Items"])
    return found


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _mapping_gone(lam, uuid: str) -> bool:
    try:
        lam.get_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """On a keys-only stream, an anything-but filter on the table key forwards the INSERT, MODIFY
    and REMOVE records of every other key and never a record of an excluded key.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-ddb-filtering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    source = _new_table(ctx, ddb, "sim2real-kofilt-src-", "KEYS_ONLY")
    sink = _new_table(ctx, ddb, "sim2real-kofilt-sink-", None)

    role_name = ctx.unique_name("sim2real-kofilt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned role ARN {role_arn!r}"
    )
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords",
                                       "dynamodb:GetShardIterator"],
         "Resource": source["stream"]},
        {"Effect": "Allow", "Action": "dynamodb:ListStreams", "Resource": "*"},
        {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": sink["arn"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="keys-filter",
                        PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="keys-filter"),
        "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-kofilt-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _retry_propagation(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_SOURCE)}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"SINK": sink["name"]}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    uuid = _retry_propagation(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=source["stream"], StartingPosition="TRIM_HORIZON",
        BatchSize=10, MaximumBatchingWindowInSeconds=0,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(_FILTER)}]})["UUID"])

    def drop_mapping(u=uuid) -> None:
        try:
            lam.delete_event_source_mapping(UUID=u)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        # The function and role stay until the mapping's pollers have stopped using them.
        _wait_for(ctx, lambda: _mapping_gone(lam, u), f"mapping {u} to be deleted", 120.0)

    ctx.on_cleanup(drop_mapping)
    assert re.fullmatch(_UUID, uuid), f"CreateEventSourceMapping returned UUID {uuid!r}"
    _wait_for(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"] == "Enabled",
              "the mapping to be Enabled", 180.0)

    # A kept key's insert proves the poller is reading before the graded writes start.
    ddb.put_item(TableName=source["name"], Item={"pk": {"S": _WARM}, "n": {"N": "0"}})
    _wait_for(ctx, lambda: f"{_WARM}#INSERT" in _sink_keys(ddb, sink["name"]),
              "the first kept insert to reach the function", 240.0)

    for key in _EXCLUDED + _KEPT:
        ddb.put_item(TableName=source["name"], Item={"pk": {"S": key}, "n": {"N": "1"}})
        ddb.put_item(TableName=source["name"], Item={"pk": {"S": key}, "n": {"N": "2"}})
        ddb.delete_item(TableName=source["name"], Key={"pk": {"S": key}})
    tail_at = time.monotonic()
    ddb.put_item(TableName=source["name"], Item={"pk": {"S": _TAIL}, "n": {"N": "3"}})

    want = {f"{k}#{e}" for k in _KEPT for e in _EVENTS} | {f"{_WARM}#INSERT", f"{_TAIL}#INSERT"}
    _wait_for(ctx, lambda: want <= _sink_keys(ddb, sink["name"]),
              "every record of the kept keys to reach the function", 180.0)
    latency = time.monotonic() - tail_at

    # Keep reading after the kept records arrive so a late excluded record is caught and quoted.
    hold_until = time.monotonic() + max(10.0, 3.0 * latency)
    got = _sink_keys(ddb, sink["name"])
    while time.monotonic() < hold_until:
        time.sleep(2.0)
        got = _sink_keys(ddb, sink["name"])

    leaked = sorted(r for r in got if r.split("#", 1)[0] in _EXCLUDED)
    assert leaked == [], f"records of excluded keys reached the function: {leaked!r}"
    removes = sorted(r for r in got if r.endswith("#REMOVE"))
    assert removes == sorted(f"{k}#REMOVE" for k in _KEPT), (
        f"REMOVE records forwarded were {removes!r}, not one per kept key"
    )
    assert got == want, (
        f"the function saw {sorted(got)!r}; the key filter forwards exactly {sorted(want)!r}"
    )

    held = lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"]
    assert [json.loads(f["Pattern"]) for f in held] == [_FILTER], (
        f"the mapping reads back filters {held!r}, not the key filter it was given"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
