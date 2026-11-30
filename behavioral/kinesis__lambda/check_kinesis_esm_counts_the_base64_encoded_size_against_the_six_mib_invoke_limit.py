"""kinesis-esm-counts-the-base64-encoded-size-against-the-six-mib-invoke-limit."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-counts-the-base64-encoded-size-against-the-six-mib-invoke-limit"
GROUP = "batching"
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

# Five records of 1,000,000 bytes: 4.77 MiB raw, which a 6 MiB payload would hold, but about
# 6.36 MiB once each is base64-encoded into the event, which it cannot.
_RECORDS = 5
_RECORD_BYTES = 1_000_000


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Five 1,000,000-byte records on one shard (4.77 MiB raw, 6.36 MiB base64-encoded) reach the
    function in two or more invocations under BatchSize=100: a batch is sized by its encoded
    payload against the 6 MiB invoke limit, not by the raw record bytes.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    src = _new_stream(ctx, kin, "sim2real-xsvc-b64src-")
    sink = _new_stream(ctx, kin, "sim2real-xsvc-b64out-")
    wrote = [_put_big(kin, src["name"], i) for i in range(_RECORDS)]
    assert len(set(wrote)) == _RECORDS, f"the source accepted {len(set(wrote))} distinct records"

    role = _new_role(ctx, iam, [
        {"Effect": "Allow", "Resource": src["arn"],
         "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards"]},
        {"Effect": "Allow", "Resource": "*", "Action": ["kinesis:ListStreams"]},
        {"Effect": "Allow", "Resource": sink["arn"], "Action": ["kinesis:PutRecord"]},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
    ])
    fn = _new_function(ctx, lam, logs, role, {"SINK": sink["name"], "WHO": "big"})
    esm = _new_mapping(ctx, lam, EventSourceArn=src["arn"], FunctionName=fn,
                       StartingPosition="TRIM_HORIZON", BatchSize=100)
    assert _settle(lam, esm) == "Enabled", "the mapping did not settle Enabled"

    reader = _Reader(kin, sink["name"])
    entries = reader.wait_for(lambda es: set(wrote) <= {s for e in es for s in e["seqs"]},
                              "every large record reaches the function")
    batches = [e["seqs"] for e in entries]
    delivered = {s for b in batches for s in b}
    assert delivered == set(wrote), (
        f"the function saw {len(delivered)} distinct records, expected exactly the {_RECORDS} put"
    )
    assert all(len(b) < _RECORDS for b in batches), (
        f"one invocation carried all {_RECORDS} records (over 6 MiB encoded); batch sizes "
        f"{[len(b) for b in batches]!r}"
    )
    assert len(batches) >= 2, f"the records arrived in {len(batches)} invocation(s), expected two or more"


def _put_big(kin, name: str, i: int) -> str:
    data = (b"%d" % i) * _RECORD_BYTES
    for attempt in range(10):
        try:
            return kin.put_record(StreamName=name, PartitionKey="one", Data=data)["SequenceNumber"]
        except ClientError as exc:
            # One shard takes 1 MB/s; a second large put inside the same second is throttled.
            if exc.response["Error"]["Code"] != "ProvisionedThroughputExceededException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 10))
    raise AssertionError("unreachable")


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
    name = ctx.unique_name("sim2real-xsvc-b64role-")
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
    name = ctx.unique_name("sim2real-xsvc-b64fn-")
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
