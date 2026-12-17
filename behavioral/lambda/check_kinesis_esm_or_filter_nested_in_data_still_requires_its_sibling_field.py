"""kinesis-esm-or-filter-nested-in-data-still-requires-its-sibling-field."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-or-filter-nested-in-data-still-requires-its-sibling-field"
GROUP = "event-filtering"
SERVICES = ["kinesis", "lambda"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_CODE = """
import base64
import json

def handler(event, context):
    for record in event["Records"]:
        doc = json.loads(base64.b64decode(record["kinesis"]["data"]))
        print("SEEN " + doc["label"])
"""
# The $or sits inside data beside kind, so a record must match kind AND one $or branch.
_PATTERN = {"data": {"kind": ["order"],
                     "$or": [{"total": [{"numeric": [">", 100]}]}, {"priority": ["high"]}]}}
# label -> the record's fields besides its label
_SENT = {
    "order-large-total": {"kind": "order", "total": 250, "priority": "low"},
    "order-high-priority": {"kind": "order", "total": 20, "priority": "high"},
    "order-both-branches": {"kind": "order", "total": 500, "priority": "high"},
    "order-neither-branch": {"kind": "order", "total": 100, "priority": "low"},
    "refund-both-branches": {"kind": "refund", "total": 500, "priority": "high"},
}
_PASSING = {"order-large-total", "order-high-priority", "order-both-branches"}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and swallows only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 40.0))


def _until(ctx, read, done, seconds: float, what: str):
    """Poll ``read()`` until ``done(value)``; fail naming ``what`` and the last value."""
    deadline = time.monotonic() + _cap(ctx, seconds)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {value!r}")
        time.sleep(2)


def _lag_tolerant(call):
    """Repeat ``call`` while a new role is still invisible to Lambda; ten tries at most."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 12.0)
    raise AssertionError("role never became usable")


def _drop_log_group(ctx, logs, group: str) -> None:
    """Delete ``group`` until three reads in a row find it gone; a late flush can recreate it."""
    deadline = time.monotonic() + _cap(ctx, 40.0)
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group!r} kept coming back")
            time.sleep(2)


def _mapping_gone(ctx, lam, uuid: str, seconds: float) -> None:
    """Delete the mapping and wait for its read to answer not-found."""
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

    _until(ctx, state, lambda s: s is None, seconds, "the deleted mapping is still readable")


def _seen(logs, group: str) -> set[str]:
    labels: set[str] = set()
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern='"SEEN"'):
            for event in page["events"]:
                labels.add(event["message"].split("SEEN ", 1)[1].strip())
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return labels


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An $or nested in a Kinesis data pattern passes a record matching either branch only when its
    sibling field matches too; a record matching no branch, or both but not the sibling, is dropped.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis-filtering.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-patterns.html
    """
    lam = ctx.client("lambda")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-ornest-s-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    summary = _until(
        ctx, lambda: kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", 180.0, "the stream never became ACTIVE")
    stream_arn = summary["StreamARN"]

    fn = ctx.unique_name("sim2real-ornest-fn-")
    group = f"/aws/lambda/{fn}"
    role = ctx.unique_name("sim2real-ornest-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-own-stream", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"]},
            {"Effect": "Allow", "Resource": "*", "Action": ["kinesis:ListStreams"]},
            {"Effect": "Allow",
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-own-stream"),
        "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _CODE)
    ctx.on_cleanup(lambda: _drop_log_group(ctx, logs, group))
    _lag_tolerant(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
           lambda s: s == "Active", 120.0, "the function never became Active")

    mapping = _lag_tolerant(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON",
        BatchSize=10, FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
        Tags={"sim2real": CHECK}))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _mapping_gone(ctx, lam, uuid, 45.0))
    _until(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
           lambda s: s == "Enabled", 180.0, "the mapping never became Enabled")

    for label, fields in _SENT.items():
        kinesis.put_record(StreamName=stream, PartitionKey=label,
                           Data=json.dumps({"label": label, **fields}).encode())

    started = time.monotonic()
    seen = _until(ctx, lambda: _seen(logs, group), lambda s: _PASSING <= s, 240.0,
                  "the orders matching an $or branch never reached the function")
    latency = time.monotonic() - started
    # Hold the other records' absence for three times the passing ones' latency.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        time.sleep(2)
        seen |= _seen(logs, group)
    assert seen == _PASSING, (
        f"the function saw {sorted(seen)!r}; kind 'order' AND (total > 100 OR priority 'high') passes only "
        f"{sorted(_PASSING)!r}")

    # Deleted here so the cleanup chain is left only fast deletes.
    _mapping_gone(ctx, lam, uuid, 150.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
