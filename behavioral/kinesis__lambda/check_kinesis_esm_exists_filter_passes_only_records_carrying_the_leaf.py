"""kinesis-esm-exists-filter-passes-only-records-carrying-the-leaf."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-exists-filter-passes-only-records-carrying-the-leaf"
GROUP = "event-filtering"
SERVICES = ["kinesis", "lambda"]

# Each record's body beyond its label, keyed by the label the handler reports back.
_RECORDS = [
    ("hit-string", {"owner": "team-a"}),
    ("miss-absent", {"team": "team-a"}),
    ("miss-intermediate", {"owner": {"name": "team-a"}}),
    ("hit-zero", {"owner": 0}),
    ("hit-last", {"owner": "team-b"}),
]
_EXPECTED = {"hit-string", "hit-zero", "hit-last"}

_HANDLER = """
import base64, json, os
import boto3

_kinesis = boto3.client("kinesis")


def handler(event, context):
    seen = [json.loads(base64.b64decode(r["kinesis"]["data"]))["label"] for r in event["Records"]]
    _kinesis.put_record(StreamName=os.environ["REPORT_STREAM"], PartitionKey="report",
                        Data=json.dumps(seen).encode())
    return len(seen)
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _stream(ctx, kin, prefix: str) -> str:
    """A one-shard stream, deleted at cleanup; returns its ARN once ACTIVE."""
    name = ctx.unique_name(prefix)
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda n=name: kin.delete_stream(StreamName=n, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its stream and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("event source mapping still present 120 s after its delete")


def _retry_role(call, attempts: int = 10):
    """Run ``call`` through IAM propagation of a fresh role; only InvalidParameterValue retries."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


class _Reader:
    """Follows one iterator over the report stream's only shard."""

    def __init__(self, kin, arn: str):
        self.kin = kin
        shard = kin.list_shards(StreamARN=arn)["Shards"][0]["ShardId"]
        self.it = kin.get_shard_iterator(StreamARN=arn, ShardId=shard,
                                         ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        self.labels: list[str] = []

    def read(self) -> bool:
        """One GetRecords; True when the batch was empty and the reader is at the tip."""
        out = self.kin.get_records(ShardIterator=self.it, Limit=1000)
        self.it = out["NextShardIterator"]
        for rec in out["Records"]:
            self.labels.extend(json.loads(rec["Data"]))
        return not out["Records"] and out.get("MillisBehindLatest", 0) == 0


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping filter {"exists": true} on a data field invokes the function only for
    records holding that field as a leaf, falsy values included; an absent or object field is dropped.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    source_arn = _stream(ctx, kin, "sim2real-xsvc-exs-src-")
    report_arn = _stream(ctx, kin, "sim2real-xsvc-exs-rep-")
    report_name = report_arn.rsplit("/", 1)[1]

    role = ctx.unique_name("sim2real-xsvc-exs-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="stream-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                        "kinesis:DescribeStreamSummary", "kinesis:ListShards"]},
            {"Effect": "Allow", "Resource": report_arn, "Action": "kinesis:PutRecord"}]}))

    fn = ctx.unique_name("sim2real-xsvc-exs-fn-")
    _retry_role(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"REPORT_STREAM": report_name}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pattern = {"data": {"owner": [{"exists": True}]}}
    mapping = _retry_role(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=source_arn, StartingPosition="TRIM_HORIZON", BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]}, Tags={"sim2real": CHECK}))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))

    deadline = time.monotonic() + 180
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        assert time.monotonic() < deadline, f"mapping state stayed {state!r}, expected 'Enabled'"
        time.sleep(2)
    stored = json.loads(lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"][0]["Pattern"])
    assert stored == pattern, f"the mapping stored pattern {stored!r}, expected {pattern!r}"

    # One shard keeps put order, so the last matching record arriving proves every earlier one
    # has been evaluated.
    for label, body in _RECORDS:
        kin.put_record(StreamARN=source_arn, PartitionKey="one",
                       Data=json.dumps({"label": label, **body}).encode())

    reader = _Reader(kin, report_arn)
    deadline = time.monotonic() + 240
    delay = 1.0
    while True:
        reader.read()
        if "hit-last" in reader.labels:
            break
        assert time.monotonic() < deadline, (
            f"the last matching record never reached the function; it saw {sorted(set(reader.labels))!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 5.0)
    for _ in range(20):
        if reader.read():
            break
        time.sleep(1)

    seen = set(reader.labels)
    assert seen == _EXPECTED, (
        f"the function saw {sorted(seen)!r}; expected exactly {sorted(_EXPECTED)!r} "
        f"(leaked: {sorted(seen - _EXPECTED)!r}, missing: {sorted(_EXPECTED - seen)!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
