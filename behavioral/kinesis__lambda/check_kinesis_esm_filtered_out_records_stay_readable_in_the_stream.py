"""kinesis-esm-filtered-out-records-stay-readable-in-the-stream."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-filtered-out-records-stay-readable-in-the-stream"
GROUP = "filtering"
SERVICES = ["kinesis", "lambda"]

_TAG = {"sim2real": "kinesis-esm-filter-retention"}

_RELAY = """\
import json
import os

import boto3

_out = boto3.client("kinesis")


def handler(event, context):
    rows = [
        {
            "id": r["eventID"],
            "src": r["eventSourceARN"],
            "seq": r["kinesis"]["sequenceNumber"],
            "data": r["kinesis"]["data"],
        }
        for r in event.get("Records", [])
    ]
    body = json.dumps({"tag": event.get("tag", "mapping"), "rows": rows}).encode()
    try:
        _out.put_record(StreamName=os.environ["RELAY_TO"], PartitionKey="relay", Data=body)
    except Exception as exc:
        return {"relayed": False, "why": type(exc).__name__}
    return {"relayed": True}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, done, *, timeout_s: float, every_s: float, what: str):
    """Poll ``probe()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {timeout_s}s, last saw {value!r}")
        time.sleep(every_s)


def _new_stream(ctx, kin, label: str, shards: int = 1) -> str:
    """A provisioned stream of the check's own with ``shards`` shards, ACTIVE; returns its ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    kin.create_stream(
        StreamName=name, ShardCount=shards, StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAG
    )
    ctx.on_cleanup(
        _teardown(lambda: kin.delete_stream(StreamName=name), "ResourceNotFoundException")
    )
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _relay_role(ctx, iam, source_arn: str, relay_arn: str) -> str:
    """An execution role that may read the source stream and write the relay stream, nothing else."""
    name = ctx.unique_name("sim2real-xsvc-relay-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"],
             "Resource": source_arn},
            {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": relay_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="stream-access", PolicyDocument=json.dumps(grants))
    return arn


def _relay_function(ctx, lam, role_arn: str, relay_name: str) -> str:
    """The relay function, created once its new role is assumable, then Active."""
    name = ctx.unique_name("sim2real-xsvc-relay-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("relay.py", _RELAY)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="relay.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=30, Tags=_TAG,
                Environment={"Variables": {"RELAY_TO": relay_name}},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60}
    )
    return name


def _confirm_relay_can_write(lam, fn: str) -> None:
    """Invoke the relay directly until its write grant has propagated."""
    for attempt in range(10):
        out = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": "warmup", "Records": []}))
        answer = json.loads(out["Payload"].read())
        if out.get("FunctionError") is None and answer.get("relayed") is True:
            return
        if attempt == 9:
            raise AssertionError(f"relay never wrote to its stream: {out.get('FunctionError')!r} "
                                 f"{answer!r}")
        time.sleep(min(2 ** attempt, 10))


def _create_mapping(lam, **kwargs) -> str:
    """CreateEventSourceMapping once the stream-read grant has propagated; returns its UUID."""
    for attempt in range(10):
        try:
            return lam.create_event_source_mapping(**kwargs)["UUID"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _retire_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until Lambda no longer knows it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    for _ in range(20):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(3)
    raise AssertionError("mapping still present 60s after its delete")


class _ShardTail:
    """Follows one shard from its oldest record, returning each new record's bytes."""

    def __init__(self, kin, stream: str):
        shard = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
        self._kin = kin
        self._it = kin.get_shard_iterator(
            StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
        )["ShardIterator"]

    def read(self) -> list:
        got = []
        for _ in range(5):
            page = self._kin.get_records(ShardIterator=self._it, Limit=1000)
            self._it = page["NextShardIterator"]
            got.extend(page["Records"])
            if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
                break
        return got


def _put_batch(kin, stream: str, payloads: list) -> list:
    """PutRecords ``payloads``; returns their sequence numbers in put order."""
    out = kin.put_records(
        StreamName=stream,
        Records=[{"Data": p, "PartitionKey": f"pk-{i}"} for i, p in enumerate(payloads)],
    )
    assert out.get("FailedRecordCount", 0) == 0, f"PutRecords failed some entries: {out!r}"
    return [r["SequenceNumber"] for r in out["Records"]]


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Records a Kinesis mapping's filter rejects never reach the function, yet Lambda does not
    remove them: a GetRecords reader still finds every record, filtered or not, in put order.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    source_arn = _new_stream(ctx, kin, "flt-src")
    relay_arn = _new_stream(ctx, kin, "flt-out")
    source, relay = source_arn.split("/")[-1], relay_arn.split("/")[-1]
    role_arn = _relay_role(ctx, iam, source_arn, relay_arn)
    fn = _relay_function(ctx, lam, role_arn, relay)
    _confirm_relay_can_write(lam, fn)

    token = ctx.unique_name("f")
    kinds = ["skip", "pass", "skip", "pass"]
    payloads = [json.dumps({"kind": k, "n": i, "run": token}).encode() for i, k in enumerate(kinds)]
    seqs = _put_batch(kin, source, payloads)
    by_kind = {k: {s for s, kk in zip(seqs, kinds) if kk == k} for k in ("skip", "pass")}

    uuid = _create_mapping(
        lam, EventSourceArn=source_arn, FunctionName=fn, StartingPosition="TRIM_HORIZON",
        FilterCriteria={"Filters": [{"Pattern": json.dumps({"data": {"kind": ["pass"]}})}]},
    )
    ctx.on_cleanup(lambda u=uuid: _retire_mapping(lam, u))
    _wait_for(lambda: lam.get_event_source_mapping(UUID=uuid)["State"], lambda s: s == "Enabled",
              timeout_s=120, every_s=5, what="mapping Enabled")

    delivered: dict = {}
    tail = _ShardTail(kin, relay)

    def seen_so_far() -> set:
        for rec in tail.read():
            body = json.loads(rec["Data"])
            if body["tag"] == "mapping":
                delivered.update({row["seq"]: base64.b64decode(row["data"]) for row in body["rows"]})
        return set(delivered)

    # A shard is read in order, so once the last matching record has arrived every earlier
    # record, filtered ones included, has already been evaluated.
    _wait_for(seen_so_far, lambda seen: by_kind["pass"] <= seen, timeout_s=180, every_s=5,
              what="the mapping delivers the matching records")
    seen_so_far()
    leaked = {s: delivered[s] for s in by_kind["skip"] if s in delivered}
    assert not leaked, f"{len(leaked)} record(s) the filter rejects reached the function: {leaked!r}"
    assert set(delivered) == by_kind["pass"], (
        f"the function received {len(delivered)} records, expected the {len(by_kind['pass'])} "
        f"matching ones"
    )
    want = {s: p for s, p in zip(seqs, payloads) if s in by_kind["pass"]}
    assert delivered == want, f"matching records arrived as {delivered!r}, expected {want!r}"

    remaining = _ShardTail(kin, source).read()
    assert [r["SequenceNumber"] for r in remaining] == seqs, (
        f"after filtering, GetRecords from TRIM_HORIZON returns {len(remaining)} records, "
        f"expected all {len(seqs)} put, in put order"
    )
    assert [r["Data"] for r in remaining] == payloads, (
        f"records read back after filtering differ: {[r['Data'] for r in remaining]!r}"
    )

    _retire_mapping(lam, uuid)
    try:
        lam.get_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        gone = None
    assert gone == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"reading a deleted mapping gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
