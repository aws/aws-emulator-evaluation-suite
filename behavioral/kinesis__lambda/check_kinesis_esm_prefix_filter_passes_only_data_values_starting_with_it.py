"""kinesis-esm-prefix-filter-passes-only-data-values-starting-with-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-prefix-filter-passes-only-data-values-starting-with-it"
GROUP = "event-filtering"
SERVICES = ["kinesis", "lambda"]

_FORWARDER = """\
import base64
import os
import boto3

_kinesis = boto3.client("kinesis")


def handler(event, context):
    for rec in event["Records"]:
        _kinesis.put_record(
            StreamName=os.environ["FORWARD_TO"],
            Data=base64.b64decode(rec["kinesis"]["data"]),
            PartitionKey=rec["kinesis"]["partitionKey"],
        )
"""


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


def _bounded(ctx, cap_s: float) -> float:
    """``cap_s`` or less, keeping a margin of the runner's remaining budget for the asserts."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _error(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _one_shard_stream(ctx, kin, label: str) -> dict:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:128]
    kin.create_stream(StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})

    def remove(n=name) -> None:
        kin.delete_stream(StreamName=n, EnforceConsumerDeletion=True)
        kin.get_waiter("stream_not_exists").wait(
            StreamName=n, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_teardown(remove, "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    return {"name": name, "arn": summary["StreamARN"]}


def _role(ctx, source_arn: str, target_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-pfx-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arn,
         "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards"]},
        {"Effect": "Allow", "Resource": "*", "Action": "kinesis:ListStreams"},
        {"Effect": "Allow", "Resource": target_arn, "Action": "kinesis:PutRecord"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="forward", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="forward"), "NoSuchEntity"))
    return arn


def _bundle(source: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        part = zipfile.ZipInfo("forwarder.py", date_time=(2024, 1, 1, 0, 0, 0))
        part.external_attr = 0o644 << 16
        zf.writestr(part, source)
    return raw.getvalue()


def _forwarder(ctx, lam, role_arn: str, target: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-pfx-")[:64]
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="forwarder.handler",
                Role=role_arn, Code={"ZipFile": _bundle(_FORWARDER)}, Timeout=15, MemorySize=128,
                Environment={"Variables": {"FORWARD_TO": target}}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM has not finished propagating.
            if _error(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _unmap(ctx, lam, uuid: str) -> None:
    """Delete the mapping, then wait until reading it answers not-found."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if _error(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if _error(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the mapping stayed readable after its delete")
        time.sleep(2)


def _read_until(ctx, kin, stream: str, last_label: str) -> list[dict]:
    """Every record on the stream's one shard, read until ``last_label`` is seen and caught up."""
    shard = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kin.get_shard_iterator(StreamName=stream, ShardId=shard,
                                ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    got: list[dict] = []
    deadline = time.monotonic() + _bounded(ctx, 180.0)
    while True:
        page = kin.get_records(ShardIterator=it, Limit=100)
        got.extend(json.loads(r["Data"]) for r in page["Records"])
        it = page["NextShardIterator"]
        done = any(g.get("label") == last_label for g in got)
        if done and not page["Records"] and page["MillisBehindLatest"] == 0:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the forwarded stream held {[g.get('label') for g in got]!r}, "
                f"never the closing record {last_label!r}"
            )
        time.sleep(1)


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping filter using prefix on a data field passes only records whose decoded
    JSON value starts with it, the bare prefix included, case-exact; a value merely containing
    it, a missing field and a non-JSON record never reach the function.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis-filtering.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")

    source = _one_shard_stream(ctx, kin, "pfx-src")
    target = _one_shard_stream(ctx, kin, "pfx-out")
    role_arn = _role(ctx, source["arn"], target["arn"])
    fn = _forwarder(ctx, lam, role_arn, target["name"])

    pattern = {"data": {"sku": [{"prefix": "KX-"}]}}
    uuid = None
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                EventSourceArn=source["arn"], FunctionName=fn, StartingPosition="TRIM_HORIZON",
                BatchSize=10, Enabled=True,
                FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # The stream grants on the role may not be visible to Lambda yet.
            if _error(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda u=uuid: _unmap(ctx, lam, u))
    deadline = time.monotonic() + _bounded(ctx, 150.0)
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the stream mapping stayed {state!r}, never Enabled")
        time.sleep(2)

    passing = {"short": "KX-1", "bare": "KX-", "long": "KX-2048-blue-large"}
    failing = {"lower": "kx-1", "inside": "AKX-1", "other": "QZ-1", "nodash": "KX1"}
    records = [json.dumps({"label": k, "sku": v}).encode() for k, v in {**passing, **failing}.items()]
    records.append(json.dumps({"label": "nosku", "part": "KX-1"}).encode())
    records.append(b"KX-1 as plain bytes")
    # A shard is delivered in order, so once this last matching record is forwarded every
    # record before it has already been filtered.
    records.append(json.dumps({"label": "closing", "sku": "KX-999"}).encode())
    for seq, data in enumerate(records):
        kin.put_record(StreamName=source["name"], Data=data, PartitionKey=f"p{seq}")

    forwarded = _read_until(ctx, kin, target["name"], "closing")
    labels = sorted(f["label"] for f in forwarded)
    want = sorted([*passing, "closing"])
    assert labels == want, f"the function saw labels {labels!r}; the prefix filter passes {want!r}"
    for rec in forwarded:
        if rec["label"] in passing:
            assert rec["sku"] == passing[rec["label"]], (
                f"record {rec['label']!r} arrived with sku {rec['sku']!r}, "
                f"not {passing[rec['label']]!r}"
            )

    _unmap(ctx, lam, uuid)
    try:
        lam.get_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        err = (_error(exc), exc.response["Error"]["Message"])
    else:
        raise AssertionError("the deleted mapping can still be read")
    expect = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert err == expect, f"reading the deleted mapping answered {err!r}, expected {expect!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
