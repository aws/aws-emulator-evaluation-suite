"""kinesis-esm-exists-false-filter-passes-only-records-without-the-top-level-leaf."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-exists-false-filter-passes-only-records-without-the-top-level-leaf"
GROUP = "event-filtering"
SERVICES = ["lambda"]

_PATTERN = {"data": {"owner": [{"exists": False}]}}

# (mark, the rest of the JSON record); put in this order on one shard, the last one matching.
_RECORDS = [
    ("keep-absent", {"crew": "ops"}),
    ("drop-text", {"owner": "ops"}),
    ("drop-zero", {"owner": 0}),
    ("drop-empty-text", {"owner": ""}),
    ("drop-null", {"owner": None}),
    ("keep-nested-only", {"crew": {"owner": "ops"}}),
    ("keep-last", {"seq": 7}),
]
_ADMITTED = {"keep-absent", "keep-nested-only", "keep-last"}

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

_FORWARDER = """
import base64
import json
import os

import boto3

_sink = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        doc = json.loads(base64.b64decode(rec["kinesis"]["data"]))
        _sink.send_message(QueueUrl=os.environ["SEEN_QUEUE"], MessageBody=doc["mark"])
    return {"forwarded": len(event["Records"])}
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()``; the listed not-found codes mean already gone, any other failure raises."""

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_for(read, done, *, limit_s: float, about: str):
    """Read until ``done(value)``; raise naming ``about`` and the last value when time runs out."""
    give_up = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= give_up:
            raise AssertionError(f"{about} did not hold within {limit_s}s; last read {value!r}")
        time.sleep(2)


def _past_iam_lag(call, attempts: int = 8):
    """Call through the window in which a fresh role is not yet usable by Lambda."""
    pause = 2.0
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _drain(sqs, url: str) -> list[str]:
    """One receive from the sink queue; every message taken is deleted and its body returned."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in got]


def _remove_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait for it to be gone, so its poller never outlives its role."""
    lam.delete_event_source_mapping(UUID=uuid)
    give_up = time.monotonic() + 150
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= give_up:
            raise AssertionError("event source mapping still readable 150 s after its delete")
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping filter {"exists": false} passes only records whose decoded data has no such
    top-level leaf; text, 0, "" and null count as present, a same-named nested field does not.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis-filtering.html
    """
    lam = ctx.client("lambda")
    kin = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-kxf-src-")
    kin.create_stream(StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    summary = _wait_for(lambda: kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
                        lambda s: s["StreamStatus"] == "ACTIVE", limit_s=180,
                        about=f"stream {stream} reaching ACTIVE")
    stream_arn = summary["StreamARN"]

    seen_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-kxf-seen-"),
                                tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=seen_url), *_QUEUE_GONE))
    seen_arn = sqs.get_queue_attributes(QueueUrl=seen_url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]

    role = ctx.unique_name("sim2real-kxf-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": stream_arn,
         "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                    "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:SubscribeToShard"]},
        {"Effect": "Allow", "Resource": "*", "Action": "kinesis:ListStreams"},
        {"Effect": "Allow", "Resource": seen_arn, "Action": "sqs:SendMessage"}]}
    iam.put_role_policy(RoleName=role, PolicyName="kxf-access", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="kxf-access"),
                             "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-kxf-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("forward.py", _FORWARDER)
    _past_iam_lag(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="forward.handler", Role=role_arn,
        Code={"ZipFile": archive.getvalue()}, Timeout=15, MemorySize=128,
        Environment={"Variables": {"SEEN_QUEUE": seen_url}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
              lambda s: s == "Active", limit_s=120, about=f"function {fn} reaching Active")

    uuid = _past_iam_lag(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON", BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
        Tags={"sim2real": CHECK}))["UUID"]
    ctx.on_cleanup(_teardown(lambda u=uuid: _remove_mapping(lam, u), "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
              lambda s: s == "Enabled", limit_s=240, about="the mapping reaching Enabled")
    kept = json.loads(lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"][0]["Pattern"])
    assert kept == _PATTERN, f"the mapping holds pattern {kept!r}, expected {_PATTERN!r}"

    for mark, rest in _RECORDS:
        kin.put_record(StreamName=stream, Data=json.dumps({"mark": mark, **rest}).encode(),
                       PartitionKey="one-shard")

    # One shard is read in order, so once the last record is forwarded every earlier one was filtered.
    seen: list[str] = []
    give_up = time.monotonic() + 300
    while "keep-last" not in seen:
        assert time.monotonic() < give_up, (
            f"the last matching record was not forwarded within 300s; forwarded {sorted(set(seen))!r}")
        seen.extend(_drain(sqs, seen_url))
    settle_until = time.monotonic() + 10
    while time.monotonic() < settle_until:
        seen.extend(_drain(sqs, seen_url))

    assert set(seen) == _ADMITTED, (
        f"the function was handed {sorted(seen)!r}; expected exactly {sorted(_ADMITTED)!r} "
        f"(extra: {sorted(set(seen) - _ADMITTED)!r}, missing: {sorted(_ADMITTED - set(seen))!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
