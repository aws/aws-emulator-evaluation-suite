"""kinesis-esm-or-filter-passes-a-record-matching-either-branch-and-drops-one-matching-neither."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-or-filter-passes-a-record-matching-either-branch-and-drops-one-matching-neither"
GROUP = "event-filtering"
SERVICES = ["lambda"]

_DELIVERY_BUDGET_S = 420.0
_LAMBDA_TRUST = json.dumps({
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
    for rec in event["Records"]:
        doc = json.loads(base64.b64decode(rec["kinesis"]["data"]))
        print("DELIVERED " + json.dumps({"id": doc["id"]}))
    return {}
"""
# $or joins two field conditions; a record passes when either branch holds, and a record
# meeting both passes too.
_PATTERN = {"$or": [{"data": {"color": ["red"]}}, {"data": {"size": ["large"]}}]}
_RECORDS = (
    {"id": "neither", "color": "blue", "size": "small"},
    {"id": "color-only", "color": "red", "size": "small"},
    {"id": "size-only", "color": "blue", "size": "large"},
    {"id": "both", "color": "red", "size": "large"},
)
_EXPECTED = {"color-only", "size-only", "both"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _reap_log_group(ctx, logs, name: str) -> None:
    """Delete the log group until three consecutive reads find it gone."""
    deadline = time.monotonic() + _remaining(ctx, 180.0)
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still returning; {clean} clean reads")
            time.sleep(2)


def _package(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return out.getvalue()


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-esmor-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy_arn in _MANAGED:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
        ctx.on_cleanup(_teardown(
            lambda p=policy_arn: iam.detach_role_policy(RoleName=name, PolicyArn=p),
            "NoSuchEntity"))
    return arn


def _until_role_usable(call):
    """Retry ``call`` while IAM has not yet propagated the new role; 10 attempts at most."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _stream_active(ctx, kinesis, name: str) -> str:
    deadline = time.monotonic() + _remaining(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stuck in {summary['StreamStatus']!r}")
        time.sleep(2)


def _function_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + _remaining(ctx, 120.0)
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"function stuck in state {state!r}")
        time.sleep(2)


def _mapping_enabled(ctx, lam, uuid: str) -> None:
    deadline = time.monotonic() + _remaining(ctx, 180.0)
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping stuck in state {state!r}")
        time.sleep(2)


def _drop_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping, then wait for it to vanish before its stream and role go."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _remaining(ctx, 240.0)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("mapping still readable after its delete")
        time.sleep(2)


def _ids_logged(logs, group: str) -> list[str]:
    ids: list[str] = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern='"DELIVERED"'):
            for event in page["events"]:
                ids.append(json.loads(event["message"].split("DELIVERED ", 1)[1])["id"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return ids


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
      "depends:aws-managed-policy:AWSLambdaKinesisExecutionRole")
def run(ctx) -> None:
    """A Kinesis mapping filter whose pattern is an $or of two data conditions invokes the function
    for records meeting either or both conditions and drops a record meeting neither.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis-filtering.html
    """
    lam = ctx.client("lambda")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _role(ctx, iam)

    stream = ctx.unique_name("sim2real-esmor-ks-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    stream_arn = _stream_active(ctx, kinesis, stream)

    fn = ctx.unique_name("sim2real-esmor-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, logs, group))
    _until_role_usable(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package(_SOURCE)}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _function_active(ctx, lam, fn)

    # The record matching neither branch goes first: the shard is read in order, so it is
    # evaluated before the records that must arrive.
    for record in _RECORDS:
        kinesis.put_record(StreamName=stream, PartitionKey="p",
                           Data=json.dumps(record).encode())

    mapping = _until_role_usable(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON",
        BatchSize=10, FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
    ))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _drop_mapping(ctx, lam, uuid))
    _mapping_enabled(ctx, lam, uuid)

    began = time.monotonic()
    deadline = began + _remaining(ctx, _DELIVERY_BUDGET_S)
    # Log reads are not monotonic, so every read is added to what was already seen.
    seen = set(_ids_logged(logs, group))
    while not _EXPECTED <= seen:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected {sorted(_EXPECTED)!r} to arrive; the function saw {sorted(seen)!r}")
        time.sleep(2)
        seen |= set(_ids_logged(logs, group))
    latency = time.monotonic() - began

    # The unmatched record's absence is held over three times the others' delivery latency.
    until = time.monotonic() + min(max(10.0, 3 * latency), _remaining(ctx, 600.0))
    while time.monotonic() < until:
        time.sleep(2)
        seen |= set(_ids_logged(logs, group))
    assert seen == _EXPECTED, (
        f"the function saw {sorted(seen)!r}; blue and small meets neither branch, so expected "
        f"{sorted(_EXPECTED)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
