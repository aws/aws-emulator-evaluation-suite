"""kinesis-esm-without-starting-position-rejected-while-mapping-reads-both-shards."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-without-starting-position-rejected-while-mapping-reads-both-shards"
GROUP = "event-source-mapping"
SERVICES = ["kinesis", "lambda"]

_PER_SHARD = 3

# Each batch is summarised into one record on the sink stream: the shard of every record and
# its decoded data. Errors are returned, never raised, so no batch is ever retried.
_SOURCE = """
import base64
import json
import os

import boto3

_sink = boto3.client("kinesis")


def handler(event, context):
    records = event.get("Records", [])
    summary = {
        "arns": sorted({r["eventSourceARN"] for r in records}),
        "items": [[r["eventID"].split(":", 1)[0],
                   base64.b64decode(r["kinesis"]["data"]).decode()] for r in records],
    }
    try:
        _sink.put_record(StreamName=os.environ["SINK"], PartitionKey="summary",
                         Data=json.dumps(summary).encode())
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__}
    return {"ok": True}
"""


def _teardown(undo, *gone: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 4.0,
                    budget_s: float = 40.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent, raising past the budget."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _new_stream(ctx, kin, shards: int) -> tuple:
    name = ctx.unique_name("sim2real-xsvc-esm-")
    kin.create_stream(StreamName=name, ShardCount=shards,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})

    def drop() -> None:
        kin.delete_stream(StreamName=name)
        kin.get_waiter("stream_not_exists").wait(StreamName=name,
                                                 WaiterConfig={"Delay": 2, "MaxAttempts": 20})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    return name, arn


def _function_role(ctx, source_arn: str, sink_arn: str) -> str:
    """A Lambda role that reads the source stream, writes its logs and puts to the sink only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-esm-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    reader = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arn,
         "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                    "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:ListStreams"]},
        {"Effect": "Allow", "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="stream-read", PolicyDocument=json.dumps(reader))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-read"), "NoSuchEntity"))
    sink = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": sink_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="sink-put", PolicyDocument=json.dumps(sink))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="sink-put"),
                             "NoSuchEntity"))
    return arn


def _drop_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until Lambda no longer knows it."""
    lam.delete_event_source_mapping(UUID=uuid)
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("event source mapping still present 120s after its delete")
        time.sleep(4)


def _mappings(lam, fn: str) -> list:
    pages = lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn)
    return [m["UUID"] for page in pages for m in page["EventSourceMappings"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping with no StartingPosition is refused and creates nothing; a mapping
    from TRIM_HORIZON reads every shard of a two-shard stream, each batch from one shard only.
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-esm-")

    source, source_arn = _new_stream(ctx, kin, 2)
    sink, sink_arn = _new_stream(ctx, kin, 1)
    role_arn = _function_role(ctx, source_arn, sink_arn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A new role is not assumable at once; Lambda refuses it until IAM has propagated.
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _zip(_SOURCE)},
                                Timeout=30, MemorySize=128, Tags={"sim2real": CHECK},
                                Environment={"Variables": {"SINK": sink}})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The sink grant propagates like any IAM change; an empty batch proves it before any mapping.
    for attempt in range(10):
        ack = json.loads(lam.invoke(FunctionName=fn, Payload=b'{"Records": []}')["Payload"].read())
        if ack.get("ok"):
            break
        assert attempt < 9, f"the function could not write to the sink: {ack!r}"
        time.sleep(min(2 ** attempt, 15))

    shards = kin.list_shards(StreamName=source)["Shards"]
    assert len(shards) == 2, f"a two-shard stream lists {len(shards)} shards"
    sent = {}
    for shard in shards:
        for i in range(_PER_SHARD):
            data = f"{shard['ShardId']}-{i}"
            put = kin.put_record(StreamName=source, Data=data.encode(), PartitionKey="routed",
                                 ExplicitHashKey=shard["HashKeyRange"]["StartingHashKey"])
            assert put["ShardId"] == shard["ShardId"], (
                f"hash key routed {data!r} to {put['ShardId']!r}, not {shard['ShardId']!r}")
            sent[data] = shard["ShardId"]

    def unpositioned():
        made = lam.create_event_source_mapping(
            EventSourceArn=source_arn, FunctionName=fn, BatchSize=10, Tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda u=made["UUID"]: _drop_mapping(lam, u),
                                 "ResourceNotFoundException"))
        return made["State"]

    got = _refusal(unpositioned)
    expected = ("InvalidParameterValueException",
                "1 validation error detected: Value null at 'startingPosition' "
                "failed to satisfy constraint: Member must not be null.")
    assert got == expected, f"a mapping with no StartingPosition answered {got!r}, expected {expected!r}"
    listed = _mappings(lam, fn)
    assert listed == [], f"the refused mapping left {len(listed)} mapping(s) on the function"

    uuid = lam.create_event_source_mapping(
        EventSourceArn=source_arn, FunctionName=fn, BatchSize=10,
        StartingPosition="TRIM_HORIZON", Tags={"sim2real": CHECK})["UUID"]
    ctx.on_cleanup(_teardown(lambda: _drop_mapping(lam, uuid), "ResourceNotFoundException"))
    deadline = time.monotonic() + 240
    state = lam.get_event_source_mapping(UUID=uuid)["State"]
    while state != "Enabled":
        assert time.monotonic() < deadline, f"mapping state is {state!r} after 240s, expected 'Enabled'"
        time.sleep(5)
        state = lam.get_event_source_mapping(UUID=uuid)["State"]

    sink_shard = kin.list_shards(StreamName=sink)["Shards"][0]["ShardId"]
    iterator = kin.get_shard_iterator(StreamName=sink, ShardId=sink_shard,
                                      ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    batches, seen = [], {}
    deadline = time.monotonic() + 180
    while set(seen) != set(sent):
        assert time.monotonic() < deadline, (
            f"{len(seen)} of {len(sent)} records reached the function in 180s")
        out = kin.get_records(ShardIterator=iterator, Limit=100)
        iterator = out["NextShardIterator"]
        for rec in out["Records"]:
            summary = json.loads(rec["Data"])
            if summary["items"]:
                batches.append(summary)
                for shard_id, data in summary["items"]:
                    seen.setdefault(data, []).append(shard_id)
        if set(seen) != set(sent):
            time.sleep(4)

    assert {d: ids[0] for d, ids in seen.items()} == sent, (
        f"records arrived tagged with shards {seen!r}, expected {sent!r}")
    assert {s for b in batches for s, _ in b["items"]} == {s["ShardId"] for s in shards}, (
        "the mapping did not read both shards")
    for b in batches:
        assert b["arns"] == [source_arn], f"a batch named {len(b['arns'])} event source ARN(s)"
        assert len({s for s, _ in b["items"]}) == 1, (
            f"one batch mixed records from shards {sorted({s for s, _ in b['items']})!r}")

    _drop_mapping(lam, uuid)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
