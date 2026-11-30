"""kinesis-esm-retry-starts-at-the-lowest-reported-batch-item-failure."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-retry-starts-at-the-lowest-reported-batch-item-failure"
GROUP = "stream-partial-batch"
SERVICES = ["kinesis", "lambda"]

# Each invocation appends its batch to the journal stream. A batch that opens with n=0 reports n=3
# and then n=1 as failed, higher first, so the list order and the sequence order disagree.
_HANDLER = """
import base64, json, os
import boto3

_kinesis = boto3.client("kinesis")

def handler(event, context):
    recs = event["Records"]
    ns = [json.loads(base64.b64decode(r["kinesis"]["data"]))["n"] for r in recs]
    _kinesis.put_record(StreamName=os.environ["JOURNAL"], PartitionKey="journal",
                        Data=json.dumps({"ns": ns}).encode())
    if not ns or ns[0] != 0:
        return {"batchItemFailures": []}
    by_n = {n: r["kinesis"]["sequenceNumber"] for n, r in zip(ns, recs)}
    return {"batchItemFailures": [{"itemIdentifier": by_n[n]} for n in (3, 1) if n in by_n]}
"""

_RECORDS = 6
_JOURNAL_WAIT_S = 360.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _wait_cap(ctx, cap_s: float) -> float:
    """``cap_s``, cut to the runner's remaining time less a margin so the wait fails by itself."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _stream(ctx, kin, label: str) -> dict:
    """A one-shard provisioned stream, Active, its delete registered."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while True:
        desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if desc["StreamStatus"] == "ACTIVE":
            return {"name": name, "arn": desc["StreamARN"]}
        assert time.monotonic() < deadline, f"stream {name} stuck in {desc['StreamStatus']!r}"
        time.sleep(2)


def _role(ctx, source_arn: str, journal_arn: str) -> str:
    """An execution role that reads the source and writes the journal; it writes no logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-lowrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arn,
         "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards"]},
        {"Effect": "Allow", "Resource": journal_arn, "Action": "kinesis:PutRecord"}]}
    iam.put_role_policy(RoleName=name, PolicyName="stream-io", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-io"), "NoSuchEntity"))
    return arn


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _while_role_settles(call):
    """Run ``call``, retrying a bounded number of times while Lambda cannot yet use the new role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "InvalidParameterValueException" and (
                "cannot be assumed" in err.get("Message", "")
                or "permission" in err.get("Message", "").lower())
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its function and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 150
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event source mapping {uuid} still exists after 150s")
        time.sleep(2)


def _journal(kin, stream: str):
    """A reader of the journal stream: each call returns the batches appended since the last one."""
    shard = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    state = {"it": kin.get_shard_iterator(StreamName=stream, ShardId=shard,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]}

    def read() -> list[list[int]]:
        out = kin.get_records(ShardIterator=state["it"], Limit=100)
        state["it"] = out["NextShardIterator"]
        return [json.loads(r["Data"])["ns"] for r in out["Records"]]

    return read


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """When a Kinesis handler reports several batchItemFailures, the mapping checkpoints at the lowest
    sequence number among them, whatever their order in the list, and redelivers every record from
    there; the record before it is never redelivered.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-kinesis-batchfailurereporting.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    source = _stream(ctx, kin, "src")
    journal = _stream(ctx, kin, "jrnl")
    role_arn = _role(ctx, source["arn"], journal["arn"])

    fn = ctx.unique_name("sim2real-xsvc-lowfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _while_role_settles(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"JOURNAL": journal["name"]}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while lam.get_function_configuration(FunctionName=fn).get("State") != "Active":
        assert time.monotonic() < deadline, f"function {fn} never became Active"
        time.sleep(2)

    # Every record is on the shard before the mapping exists, so the first poll sees them together.
    for n in range(_RECORDS):
        kin.put_record(StreamName=source["name"], PartitionKey="one-key",
                       Data=json.dumps({"n": n}).encode())

    mapping = _while_role_settles(lambda: lam.create_event_source_mapping(
        EventSourceArn=source["arn"], FunctionName=fn, StartingPosition="TRIM_HORIZON",
        BatchSize=10, MaximumBatchingWindowInSeconds=0, MaximumRetryAttempts=2,
        FunctionResponseTypes=["ReportBatchItemFailures"], Tags={"sim2real": CHECK}))
    ctx.on_cleanup(lambda u=mapping["UUID"]: _delete_mapping(lam, u))
    assert mapping["FunctionResponseTypes"] == ["ReportBatchItemFailures"], (
        f"the mapping stores FunctionResponseTypes {mapping.get('FunctionResponseTypes')!r}")

    read = _journal(kin, journal["name"])
    batches: list[list[int]] = []
    deadline = time.monotonic() + _wait_cap(ctx, _JOURNAL_WAIT_S)
    while len(batches) < 2:
        batches += read()
        if len(batches) >= 2:
            break
        assert time.monotonic() < deadline, (
            f"the journal never showed the batch and its redelivery within {_JOURNAL_WAIT_S}s: "
            f"{batches!r}")
        # poll-interval: mapping start-up takes minutes; a slower read keeps GetRecords calls few
        time.sleep(5)

    assert batches[0] == list(range(_RECORDS)), (
        f"all {_RECORDS} records were on the shard before the mapping, so the first batch must be "
        f"all of them in order; the journal opened with {batches[0]!r} (all: {batches!r})")
    assert batches[1] == list(range(1, _RECORDS)), (
        f"the handler reported n=3 then n=1; the retry must start at the lower sequence number "
        f"(n=1) and carry every record after it, got {batches[1]!r} (all: {batches!r})")
    redelivered = [n for b in batches[1:] for n in b]
    assert 0 not in redelivered, (
        f"record n=0 came before every reported failure and was checkpointed, yet it was "
        f"redelivered: {batches!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
