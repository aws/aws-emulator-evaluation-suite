"""kinesis-esm-create-follows-the-function-role-and-is-rejected-until-it-can-read."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-create-follows-the-function-role-and-is-rejected-until-it-can-read"
GROUP = "event-source-mapping"
SERVICES = ["kinesis", "lambda"]

_RELAY = """
import json, os
import boto3

_out = boto3.client("kinesis")


def handler(event, context):
    seqs = [r["kinesis"]["sequenceNumber"] for r in event["Records"]]
    body = {"who": os.environ["WHO"], "seqs": seqs}
    try:
        _out.put_record(StreamName=os.environ["SINK"], PartitionKey=os.environ["WHO"],
                        Data=json.dumps(body).encode())
    except Exception as exc:
        print("relay failed", type(exc).__name__)
    return {"seen": len(seqs)}
"""


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A mapping is refused while the function runs under a role that cannot read the stream;
    switching only the function's execution role to one that can makes the identical create
    succeed, and records then reach the function through that role.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    src = _new_stream(ctx, kin, "sim2real-xsvc-swsrc-")
    sink = _new_stream(ctx, kin, "sim2real-xsvc-swout-")
    common = [
        {"Effect": "Allow", "Resource": sink["arn"], "Action": ["kinesis:PutRecord"]},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
    ]
    blind = _new_role(ctx, iam, common)
    reader_role = _new_role(ctx, iam, common + [
        {"Effect": "Allow", "Resource": src["arn"],
         "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards"]},
        {"Effect": "Allow", "Resource": "*", "Action": ["kinesis:ListStreams"]},
    ])
    fn = _new_function(ctx, lam, logs, blind, {"SINK": sink["name"], "WHO": "swapped"})

    mapping = dict(EventSourceArn=src["arn"], FunctionName=fn, StartingPosition="TRIM_HORIZON",
                   BatchSize=10)
    got = _refusal(ctx, lam, mapping)
    expected = (
        "InvalidParameterValueException",
        f"Cannot access stream {src['arn']}. Please ensure the role can perform the GetRecords, "
        f"GetShardIterator, DescribeStream, DescribeStreamSummary, ListShards, and ListStreams "
        f"Actions on your stream.",
    )
    assert got == expected, f"a mapping under the non-reading role returned {got!r}, expected {expected!r}"
    assert _mappings(lam, fn) == [], f"the refused create left mapping(s) {_mappings(lam, fn)!r}"

    lam.update_function_configuration(FunctionName=fn, Role=reader_role)
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    now = lam.get_function_configuration(FunctionName=fn)["Role"]
    assert now == reader_role, "the function did not report the reading role after the update"

    esm = _new_mapping(ctx, lam, **mapping)
    assert _mappings(lam, fn) == [esm], f"after the role swap the function maps {_mappings(lam, fn)!r}"
    assert _settle(lam, esm) == "Enabled", "the mapping did not settle Enabled"
    seq = kin.put_record(StreamName=src["name"], PartitionKey="p", Data=b"after-swap")["SequenceNumber"]
    entries = _Reader(kin, sink["name"]).wait_for(
        lambda es: any(seq in e["seqs"] for e in es), "the function receives the record")
    # Delivery is at least once: a batch may be relayed again, but only this record, alone.
    relayed = {s for e in entries for s in e["seqs"]}
    assert relayed == {seq} and all(e["seqs"] == [seq] for e in entries), (
        f"the sink holds {entries!r}, expected only batches of the one record"
    )


def _refusal(ctx, lam, kwargs: dict) -> tuple:
    """``(code, message)`` of a refused create; an accepted one is cleaned up and fails the check."""
    try:
        made = lam.create_event_source_mapping(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda u=made["UUID"]: _drop_mapping(lam, u))
    raise AssertionError(f"the create was accepted although the role cannot read the stream: {made!r}")


def _mappings(lam, fn: str) -> list:
    pages = lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn)
    return [m["UUID"] for p in pages for m in p["EventSourceMappings"]]


class _Reader:
    """Follows the single shard of a stream from TRIM_HORIZON, keeping every decoded entry."""

    def __init__(self, kin, name: str) -> None:
        self._kin = kin
        shard = kin.list_shards(StreamName=name)["Shards"][0]["ShardId"]
        self._it = kin.get_shard_iterator(StreamName=name, ShardId=shard,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        self.entries: list = []

    def wait_for(self, done, what: str, budget_s: float = 240.0) -> list:
        deadline = time.monotonic() + budget_s
        while True:
            out = self._kin.get_records(ShardIterator=self._it, Limit=100)
            self._it = out["NextShardIterator"]
            self.entries.extend(json.loads(r["Data"]) for r in out["Records"])
            if done(self.entries):
                return self.entries
            if time.monotonic() > deadline:
                raise AssertionError(f"timed out waiting until {what}; relayed {self.entries!r}")
            if not out["Records"]:
                time.sleep(5)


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


def _new_stream(ctx, kin, prefix: str) -> dict:
    name = ctx.unique_name(prefix)
    kin.create_stream(StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    return {"name": name, "arn": arn}


def _drop_stream(kin, name: str) -> None:
    _teardown(lambda: kin.delete_stream(StreamName=name), "ResourceNotFoundException")()
    kin.get_waiter("stream_not_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _new_role(ctx, iam, statements: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-swrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="relay",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="relay"),
                             "NoSuchEntity"))
    return arn


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", source)
    return buf.getvalue()


def _new_function(ctx, lam, logs, role_arn: str, env: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-swfn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="relay.handler", Code={"ZipFile": _zip(_RELAY)},
                                Timeout=30, MemorySize=256, Environment={"Variables": env},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role created moments ago is not assumable until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name


def _new_mapping(ctx, lam, **kwargs) -> str:
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(**kwargs)["UUID"]
            break
        except ClientError as exc:
            # The role's stream grant may not have propagated to the validating read yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda u=uuid: _drop_mapping(lam, u))
    return uuid


def _settle(lam, uuid: str, budget_s: float = 180.0) -> str:
    """The mapping's state once it leaves the transitional Creating/Enabling/Updating states."""
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state in ("Enabled", "Disabled"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping still {state!r} after {budget_s}s")
        time.sleep(3)


def _drop_mapping(lam, uuid: str) -> None:
    _teardown(lambda: lam.delete_event_source_mapping(UUID=uuid), "ResourceNotFoundException")()
    for _ in range(40):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(3)
    raise AssertionError("event source mapping still present 120 s after its delete")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
