"""kinesis-esm-without-report-batch-item-failures-ignores-reported-failures-and-redelivers-nothing."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-without-report-batch-item-failures-ignores-reported-failures-and-redelivers-nothing"
GROUP = "stream-partial-batch"
SERVICES = ["kinesis", "lambda"]

# Each invocation journals its source stream and batch. A batch opening on a multiple of ten
# reports the record after its first as failed.
_HANDLER = """
import base64, json, os
import boto3

_kinesis = boto3.client("kinesis")

def handler(event, context):
    recs = event["Records"]
    ns = [json.loads(base64.b64decode(r["kinesis"]["data"]))["n"] for r in recs]
    src = recs[0]["eventSourceARN"].rsplit("/", 1)[-1] if recs else ""
    _kinesis.put_record(StreamName=os.environ["JOURNAL"], PartitionKey="journal",
                        Data=json.dumps({"src": src, "ns": ns}).encode())
    if len(ns) > 1 and ns[0] % 10 == 0 and ns[1] == ns[0] + 1:
        return {"batchItemFailures": [{"itemIdentifier": recs[1]["kinesis"]["sequenceNumber"]}]}
    return {"batchItemFailures": []}
"""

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


def _role(ctx, source_arns: list[str], journal_arn: str) -> str:
    """An execution role that reads the sources and writes the journal; it writes no logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ignrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arns,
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
    """A reader of the journal stream: each call returns the entries appended since the last one,
    each stamped with when it was read."""
    shard = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    state = {"it": kin.get_shard_iterator(StreamName=stream, ShardId=shard,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]}

    def read() -> list[dict]:
        out = kin.get_records(ShardIterator=state["it"], Limit=100)
        state["it"] = out["NextShardIterator"]
        now = time.monotonic()
        return [{**json.loads(r["Data"]), "seen": now} for r in out["Records"]]

    return read


def _put(kin, stream: str, ns) -> None:
    for n in ns:
        kin.put_record(StreamName=stream, PartitionKey="one-key", Data=json.dumps({"n": n}).encode())


def _wait_for(ctx, read, journal: list[dict], done, what: str) -> None:
    deadline = time.monotonic() + _wait_cap(ctx, _JOURNAL_WAIT_S)
    while True:
        journal += read()
        if done():
            return
        assert time.monotonic() < deadline, f"{what} never showed in the journal: {journal!r}"
        # poll-interval: mapping start-up takes minutes; a slower read keeps GetRecords calls few
        time.sleep(4)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping without FunctionResponseTypes treats a batchItemFailures answer as success:
    the batch checkpoints and nothing is redelivered, while a twin mapping with the response type
    on the same function and the same records redelivers from the reported record.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-kinesis-batchfailurereporting.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    plain = _stream(ctx, kin, "plain")
    twin = _stream(ctx, kin, "twin")
    journal_stream = _stream(ctx, kin, "jrnl")
    role_arn = _role(ctx, [plain["arn"], twin["arn"]], journal_stream["arn"])

    fn = ctx.unique_name("sim2real-xsvc-ignfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _while_role_settles(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"JOURNAL": journal_stream["name"]}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while lam.get_function_configuration(FunctionName=fn).get("State") != "Active":
        assert time.monotonic() < deadline, f"function {fn} never became Active"
        time.sleep(2)

    first = list(range(4))
    _put(kin, plain["name"], first)
    _put(kin, twin["name"], first)
    for stream, response_types in ((plain, []), (twin, ["ReportBatchItemFailures"])):
        extra = {"FunctionResponseTypes": response_types} if response_types else {}
        made = _while_role_settles(lambda s=stream, e=extra: lam.create_event_source_mapping(
            EventSourceArn=s["arn"], FunctionName=fn, StartingPosition="TRIM_HORIZON",
            BatchSize=10, MaximumBatchingWindowInSeconds=0, MaximumRetryAttempts=2,
            Tags={"sim2real": CHECK}, **e))
        ctx.on_cleanup(lambda u=made["UUID"]: _delete_mapping(lam, u))

    read = _journal(kin, journal_stream["name"])
    journal: list[dict] = []

    def batches(stream: dict) -> list[list[int]]:
        return [e["ns"] for e in journal if e["src"] == stream["name"]]

    # The twin's redelivery is the barrier: it took the same trip the plain mapping's would have.
    _wait_for(ctx, read, journal, lambda: batches(plain) and len(batches(twin)) >= 2,
              "the plain mapping's batch and the twin's redelivery")
    assert batches(twin)[:2] == [first, first[1:]], (
        f"the twin mapping must redeliver from the reported record: {batches(twin)!r}")
    seen_at = [e["seen"] for e in journal if e["src"] == twin["name"]]
    window = max(30.0, 3 * (seen_at[1] - seen_at[0]))
    hold = time.monotonic() + window
    while time.monotonic() < hold:
        journal += read()
        time.sleep(2)
    assert batches(plain) == [first], (
        f"without FunctionResponseTypes the reported failure must be ignored and the batch "
        f"delivered once; within {window:.0f}s of the twin's redelivery the plain mapping "
        f"delivered {batches(plain)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
