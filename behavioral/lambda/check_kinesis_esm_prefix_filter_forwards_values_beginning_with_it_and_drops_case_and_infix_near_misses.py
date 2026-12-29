"""kinesis-esm-prefix-filter-forwards-values-beginning-with-it-and-drops-case-and-infix-near-misses."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-prefix-filter-forwards-values-beginning-with-it-and-drops-case-and-infix-near-misses"
GROUP = "event-filtering"
SERVICES = ["lambda"]

_ASSUME_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})
_MANAGED = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaKinesisExecutionRole",
)
_SOURCE = """
import base64
import json

def handler(event, context):
    for record in event["Records"]:
        doc = json.loads(base64.b64decode(record["kinesis"]["data"]))
        print("ARRIVED=" + doc["ref"])
    return {"ok": True}
"""
# prefix matches the start of the decoded string exactly: no case folding, no match mid-string.
_PATTERN = {"data": {"zone": [{"prefix": "eu-"}]}}
# Put in this order on one shard; the last one matches, so its arrival means all were read.
_RECORDS = (
    ("upper-case", "EU-lisbon"),
    ("inside", "neu-lisbon"),
    ("short", "eu"),
    ("whole-prefix", "eu-"),
    ("other-zone", "us-boston"),
    ("starts-with", "eu-berlin"),
)
_EXPECTED = {"whole-prefix", "starts-with"}


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _require_shape(value, pattern: str, what: str) -> str:
    """``value`` when it fully matches ``pattern``; otherwise fail naming ``what`` and its length."""
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise AssertionError(f"{what} is not in its documented form ({len(str(value))} characters)")
    return value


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if a late log flush keeps recreating it after ``budget_s``.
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


def _cap(ctx, want: float) -> float:
    """``want`` seconds, shortened to what the run has left (never below 5 s)."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 45.0))


def _package(source: str) -> bytes:
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", source)
    return blob.getvalue()


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-kpx-exec-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_ASSUME_BY_LAMBDA,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _require_shape(arn, rf"arn:aws:iam::{re.escape(ctx.account)}:role/{re.escape(name)}",
                   "the created role's ARN")
    for policy_arn in _MANAGED:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
        ctx.on_cleanup(_teardown(
            lambda n=name, p=policy_arn: iam.detach_role_policy(RoleName=n, PolicyArn=p),
            "NoSuchEntity"))
    return arn


def _while_role_settles(call):
    """``call()``, repeated while Lambda still refuses the new role or its grants (10 tries)."""
    pause = 2.0
    for attempt in range(1, 11):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 10:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 12.0)
    raise AssertionError("role retry loop ended without a result")


def _mapping_state(lam, uuid: str) -> str:
    return lam.get_event_source_mapping(UUID=uuid)["State"]


def _until_enabled(ctx, lam, uuid: str) -> None:
    deadline = time.monotonic() + _cap(ctx, 180.0)
    state = _mapping_state(lam, uuid)
    while state != "Enabled":
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping did not reach Enabled; it reads {state!r}")
        time.sleep(2)
        state = _mapping_state(lam, uuid)


def _remove_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping, then wait for not-found so the stream and role are deleted after it."""
    _teardown(lambda: lam.delete_event_source_mapping(UUID=uuid), "ResourceNotFoundException")()
    deadline = time.monotonic() + _cap(ctx, 240.0)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the mapping still reads back after its delete")
        time.sleep(2)


def _arrived(logs, group: str) -> set[str]:
    """Every ref the handler printed so far; an absent log group means nothing ran yet."""
    refs: set[str] = set()
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern='"ARRIVED="'):
            for event in page["events"]:
                refs.add(event["message"].split("ARRIVED=", 1)[1].strip())
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return refs


def _drop_stream(ctx, kinesis, name: str) -> None:
    _teardown(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")()
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(_cap(ctx, 180.0) / 2)})


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
      "depends:aws-managed-policy:AWSLambdaKinesisExecutionRole")
def run(ctx) -> None:
    """A prefix filter on a Kinesis mapping forwards only records whose decoded value begins with
    the prefix, the prefix alone included, and drops a case variant, an infix and a shorter value.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis-filtering.html
    """
    lam = ctx.client("lambda")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _execution_role(ctx, iam)

    stream = ctx.unique_name("sim2real-kpx-s-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda s=stream: _drop_stream(ctx, kinesis, s))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = _require_shape(kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"],
        rf"arn:aws:kinesis:{re.escape(ctx.region)}:{re.escape(ctx.account)}:stream/"
        rf"{re.escape(stream)}", "the stream's ARN")

    fn = ctx.unique_name("sim2real-kpx-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g, budget_s=_cap(ctx, 180.0)))
    _while_role_settles(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package(_SOURCE)}, Timeout=20, MemorySize=128,
        Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    created = _while_role_settles(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, BatchSize=10,
        StartingPosition="TRIM_HORIZON",
        FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]}))
    uuid = created["UUID"]
    ctx.on_cleanup(lambda u=uuid: _remove_mapping(ctx, lam, u))
    _require_shape(uuid, _UUID, "the mapping's UUID")
    stored = lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"]
    assert [json.loads(f["Pattern"]) for f in stored] == [_PATTERN], (
        f"the mapping reads back filters {stored!r}, expected the one pattern {_PATTERN!r}")
    _until_enabled(ctx, lam, uuid)

    sent = time.monotonic()
    for ref, zone in _RECORDS:
        kinesis.put_record(StreamName=stream, PartitionKey="one",
                           Data=json.dumps({"ref": ref, "zone": zone}).encode())

    deadline = sent + _cap(ctx, 300.0)
    seen = _arrived(logs, group)
    while not _EXPECTED <= seen:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"zones beginning with 'eu-' should reach the function; it saw {sorted(seen)!r}")
        time.sleep(2)
        seen |= _arrived(logs, group)
    latency = time.monotonic() - sent

    # Hold the near misses' absence for three times the measured delivery latency.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        time.sleep(2)
        seen |= _arrived(logs, group)
    assert seen == _EXPECTED, (
        f"the function saw {sorted(seen)!r}; only {sorted(_EXPECTED)!r} begin with 'eu-'")

    # Filtering drops records only from delivery: the shard still holds every record put.
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"],
        ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    every_ref = {ref for ref, _ in _RECORDS}
    stored_refs: set[str] = set()
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while stored_refs != every_ref:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        stored_refs |= {json.loads(r["Data"])["ref"] for r in page["Records"]}
        iterator = page["NextShardIterator"]
        if stored_refs != every_ref:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the shard returned {sorted(stored_refs)!r}, expected {sorted(every_ref)!r}")
            time.sleep(1)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
