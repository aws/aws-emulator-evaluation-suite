"""kinesis-esm-records-past-the-age-limit-at-first-read-skip-the-function-to-the-on-failure-queue."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-records-past-the-age-limit-at-first-read-skip-the-function-to-the-on-failure-queue"
GROUP = "record-age"
SERVICES = ["kinesis", "lambda", "sqs"]

# The function's own source: the boto3 client below runs inside the deployed function under its
# execution role, reporting each record it was handed to the check's own queue.
_HANDLER = '''
import base64
import os

import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    for r in event["Records"]:
        data = base64.b64decode(r["kinesis"]["data"]).decode()
        _sqs.send_message(QueueUrl=os.environ["SEEN_URL"], MessageBody=data)
    return {}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_MAX_AGE_S = 60
_AGED_S = 80.0
_WAIT_S = 300.0
_TAG = {"sim2real": "kinesis-lambda-record-age"}


def _budget(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what the check has left less a margin for its teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 90.0))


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
                    budget_s: float = 60.0) -> None:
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


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _delete_stream(kin, name: str) -> None:
    """Delete the stream and wait until it is gone."""
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so neither end is removed under it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 90.0
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError("event source mapping still present 90 s after its delete")


def _retry_while(fn, code: str, attempts: int = 10):
    """Call ``fn``, backing off while IAM propagation makes AWS answer ``code``."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("handler.py", _HANDLER)
    return buf.getvalue()


def _drain(sqs, url: str) -> list[str]:
    """Bodies of one receive of up to ten messages, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in got]


def _first(ctx, sqs, url: str, what: str) -> tuple[float, list[str]]:
    """Seconds until ``url`` yields its first messages, and those messages."""
    start = time.monotonic()
    deadline = start + _budget(ctx, _WAIT_S)
    while True:
        got = _drain(sqs, url)
        if got:
            return time.monotonic() - start, got
        assert time.monotonic() < deadline, f"no {what} arrived in {_WAIT_S:.0f}s"


def _absent_for(observe, latency_s: float, *, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, 3 * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1.0)


# timing:real-time — retention: 60 s https://docs.aws.amazon.com/lambda/latest/dg/kinesis-on-failure-destination.html
@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A record already older than MaximumRecordAgeInSeconds when the mapping first reads it is
    never handed to the function: its batch pointer goes to the on-failure queue, and the shard
    moves on to deliver a fresh record put afterwards.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/kinesis-on-failure-destination.html
    """
    lam = ctx.client("lambda")
    kin = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    base = ctx.unique_name("sim2real-xsvc-age-")
    role, fn, stream = f"{base}-role", f"{base}-fn", f"{base}-stream"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    queues: dict[str, tuple[str, str]] = {}
    for label in ("onfailure", "seen"):
        url = sqs.create_queue(QueueName=f"{base}-{label}", tags=_TAG)["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        queues[label] = (url, arn)

    kin.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kin, stream), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    token = ctx.unique_name("")
    aged_data, fresh_data = f"aged-{token}", f"fresh-{token}"
    # A stream the waiter reports ACTIVE can still answer not-found to its first write.
    aged = _retry_while(lambda: kin.put_record(
        StreamName=stream, Data=aged_data.encode(), PartitionKey="p"), "ResourceNotFoundException")
    aged_at = time.monotonic()

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                        "kinesis:DescribeStreamSummary", "kinesis:ListShards"],
             "Resource": stream_arn},
            {"Effect": "Allow", "Action": "sqs:SendMessage",
             "Resource": [queues["onfailure"][1], queues["seen"][1]]},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="consume", PolicyDocument=json.dumps(policy))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _retry_while(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="handler.handler",
        Code={"ZipFile": _zip()}, Timeout=10, Tags=_TAG,
        Environment={"Variables": {"SEEN_URL": queues["seen"][0]}},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The record must be past the 60 s age limit before any mapping can read it.
    while time.monotonic() < aged_at + _AGED_S:
        time.sleep(1.0)

    uuid = _retry_while(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON", BatchSize=10,
        MaximumRecordAgeInSeconds=_MAX_AGE_S,
        DestinationConfig={"OnFailure": {"Destination": queues["onfailure"][1]}},
    ), "InvalidParameterValueException")["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))

    _, pointers = _first(ctx, sqs, queues["onfailure"][0], "on-failure record")
    assert len(pointers) == 1, f"expected one on-failure record, got {len(pointers)}: {pointers!r}"
    record = json.loads(pointers[0])
    request = record["requestContext"]
    assert request["condition"] == "RecordAgeExceeded", (
        f"the discard names condition {request['condition']!r}, expected RecordAgeExceeded")
    assert request["functionArn"] == fn_arn, "the on-failure record names another function"
    info = record["KinesisBatchInfo"]
    assert (info["shardId"], info["startSequenceNumber"], info["endSequenceNumber"],
            info["batchSize"], info["streamArn"]) == (
        aged["ShardId"], aged["SequenceNumber"], aged["SequenceNumber"], 1, stream_arn), (
        f"the pointer does not cover exactly the aged record: {info!r}")

    kin.put_record(StreamName=stream, Data=fresh_data.encode(), PartitionKey="p")
    latency, seen = _first(ctx, sqs, queues["seen"][0], "invocation of the fresh record")
    seen += _absent_for(lambda: _drain(sqs, queues["seen"][0]), latency)
    assert aged_data not in seen, f"the function was handed the aged record: {seen!r}"
    assert set(seen) == {fresh_data}, (
        f"the function saw {seen!r}, expected only the fresh record")
    late = _drain(sqs, queues["onfailure"][0])
    assert late == [], f"the fresh record also produced on-failure records: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
