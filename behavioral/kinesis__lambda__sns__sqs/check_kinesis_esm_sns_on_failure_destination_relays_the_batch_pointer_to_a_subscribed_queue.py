"""kinesis-esm-sns-on-failure-destination-relays-the-batch-pointer-to-a-subscribed-queue."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-sns-on-failure-destination-relays-the-batch-pointer-to-a-subscribed-queue"
GROUP = "error-propagation"
SERVICES = ["kinesis", "lambda", "sns", "sqs"]

# Every batch is refused, so with no retries the one record is discarded to the destination.
_HANDLER = """
import base64

def handler(event, context):
    first = base64.b64decode(event["Records"][0]["kinesis"]["data"]).decode()
    raise RuntimeError("stream batch refused: " + first)
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 90.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find it gone; raise when the budget ends."""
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
                raise AssertionError(f"log group {name} still returned after {budget_s}s")
            time.sleep(interval_s)


def _budget(ctx, want_s: float) -> float:
    """``want_s`` shortened to what the runner has left, keeping a margin for the failure message."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _gone_mapping(lam, uuid: str, budget_s: float = 150.0) -> None:
    """Delete the mapping and wait until reading it answers not-found."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping still {state!r} {budget_s}s after its delete")
        time.sleep(2)


def _create_function(lam, name: str, role_arn: str) -> dict:
    """CreateFunction, retried a bounded number of times only while the new role is not assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" \
                    or "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    raise AssertionError("unreachable")


def _create_mapping(lam, **kwargs) -> dict:
    """CreateEventSourceMapping, retried a bounded number of times while the role's grants settle."""
    for attempt in range(10):
        try:
            return lam.create_event_source_mapping(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" \
                    or "permission" not in msg.lower() or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis record whose function batch fails is discarded to an SNS on-failure topic, and a queue
    subscribed to it receives the metadata record: the exhausted condition, the function error, and a
    KinesisBatchInfo pointer that reads the original record back from the shard, with no payload.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/kinesis-on-failure-destination.html
    """
    lam = ctx.client("lambda")
    kin = ctx.client("kinesis")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-ksof-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-ksof-t-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ksof-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]})})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    stream = ctx.unique_name("sim2real-xsvc-ksof-s-")
    kin.create_stream(StreamName=stream, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        summary = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stayed {summary['StreamStatus']!r}"
        time.sleep(2)
    stream_arn = summary["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-ksof-r-")
    role_arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
                               AssumeRolePolicyDocument=json.dumps({
                                   "Version": "2012-10-17", "Statement": [{
                                       "Effect": "Allow",
                                       "Principal": {"Service": "lambda.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-and-report", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"]},
            {"Effect": "Allow", "Resource": topic_arn, "Action": "sns:Publish"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-and-report"),
        "NoSuchEntity"))

    fn_arn = _create_function(lam, fn, role_arn)["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    marker = ctx.unique_name("rec-")
    put = kin.put_record(StreamName=stream, PartitionKey="only", Data=marker.encode())
    seq, shard = put["SequenceNumber"], put["ShardId"]

    mapping = _create_mapping(
        lam, FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON",
        BatchSize=10, MaximumRetryAttempts=0,
        DestinationConfig={"OnFailure": {"Destination": topic_arn}}, Tags={"sim2real": CHECK})
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _gone_mapping(lam, uuid))
    assert mapping["DestinationConfig"]["OnFailure"]["Destination"] == topic_arn, (
        f"the mapping stored destination {mapping.get('DestinationConfig')!r}")

    deadline = time.monotonic() + _budget(ctx, 300.0)
    bodies: list = []
    while not bodies:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=10).get("Messages", [])
        for m in got:
            bodies.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
        if not bodies:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
            assert time.monotonic() < deadline, (
                f"no on-failure record reached the subscribed queue; mapping is {state!r}")
    assert len(bodies) == 1, f"one discarded record produced {len(bodies)} messages: {bodies!r}"
    rec = bodies[0]

    req = rec.get("requestContext", {})
    assert req.get("condition") == "RetryAttemptsExhausted", (
        f"requestContext.condition is {req.get('condition')!r}")
    assert req.get("functionArn") == fn_arn, "requestContext.functionArn does not name the function"
    assert rec.get("responseContext", {}).get("functionError"), (
        f"responseContext carries no functionError: {rec.get('responseContext')!r}")
    assert "payload" not in rec, "an SNS destination record carries the payload, only S3 gets it"

    info = rec.get("KinesisBatchInfo", {})
    assert info.get("streamArn") == stream_arn, "KinesisBatchInfo.streamArn names another stream"
    assert info.get("shardId") == shard, f"KinesisBatchInfo.shardId is {info.get('shardId')!r}"
    assert info.get("batchSize") == 1, f"KinesisBatchInfo.batchSize is {info.get('batchSize')!r}"
    assert info.get("startSequenceNumber") == seq and info.get("endSequenceNumber") == seq, (
        "the batch pointer's start and end sequence numbers are not the one record's")

    it = kin.get_shard_iterator(StreamName=stream, ShardId=info["shardId"],
                                ShardIteratorType="AT_SEQUENCE_NUMBER",
                                StartingSequenceNumber=info["startSequenceNumber"])["ShardIterator"]
    back = kin.get_records(ShardIterator=it, Limit=1)["Records"]
    assert [r["Data"] for r in back] == [marker.encode()], (
        f"the pointer read back {[r['Data'] for r in back]!r}, not the discarded record")

    _gone_mapping(lam, uuid)
    pages = lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn)
    left = [m["UUID"] for page in pages for m in page["EventSourceMappings"]]
    assert left == [], f"the function still lists {len(left)} mapping(s) after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
