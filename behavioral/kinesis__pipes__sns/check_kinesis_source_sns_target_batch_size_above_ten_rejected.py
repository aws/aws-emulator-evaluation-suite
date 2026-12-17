"""kinesis-source-sns-target-batch-size-above-ten-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-sns-target-batch-size-above-ten-rejected"
GROUP = "cross-service"
SERVICES = ["kinesis", "pipes", "sns"]

_OWNER = {"sim2real": "kinesis-sns-batch-cap"}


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


def _refused(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _bounded(ctx, what: str, probe, cap_s: float):
    """Poll ``probe()`` until it returns something truthy, within cap_s and the run's time left."""
    deadline = time.monotonic() + min(cap_s, max((ctx.time_left() or 900.0) - 30, 5))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no result while waiting for {what}")
        time.sleep(2)


def _current(pipes, name: str) -> str:
    try:
        return pipes.describe_pipe(Name=name)["CurrentState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _pipe_teardown(ctx, pipes, name: str) -> None:
    _teardown(lambda: pipes.delete_pipe(Name=name), "NotFoundException")()
    _bounded(ctx, f"pipe {name} to disappear", lambda: _current(pipes, name) == "GONE", 240)


def _stream_teardown(ctx, kinesis, name: str) -> None:
    _teardown(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")()

    def absent() -> bool:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _bounded(ctx, f"stream {name} to disappear", absent, 180)


def _role_teardown(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An SNS topic target takes at most 10 records per batch: a Kinesis-source pipe asking for 11 is
    refused and not created, while one asking for 10 is created and publishes the stream's records.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    kinesis = ctx.client("kinesis")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-xsvc-bcks-")[:120]
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_OWNER)
    ctx.on_cleanup(lambda: _stream_teardown(ctx, kinesis, stream))
    stream_arn = _bounded(ctx, "the stream to become ACTIVE", lambda: (
        d["StreamARN"] if (d := kinesis.describe_stream_summary(StreamName=stream)[
            "StreamDescriptionSummary"])["StreamStatus"] == "ACTIVE" else None
    ), 180)

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-bctp-")[:200],
                                 Tags=[{"Key": k, "Value": v} for k, v in _OWNER.items()])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-bcsub-")[:80], tags=_OWNER)[
        "QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    role = ctx.unique_name("sim2real-xsvc-bcrole-")[:64]
    policy = "pipe-access"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": k, "Value": v} for k, v in _OWNER.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _role_teardown(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards",
                        "kinesis:SubscribeToShard"]},
            {"Effect": "Allow", "Resource": topic_arn, "Action": "sns:Publish"},
        ],
    }))

    def create(name: str, batch: int):
        return pipes.create_pipe(
            Name=name, RoleArn=role_arn, Source=stream_arn, Target=topic_arn, Tags=_OWNER,
            SourceParameters={"KinesisStreamParameters": {
                "StartingPosition": "TRIM_HORIZON", "BatchSize": batch}},
        )

    over = ctx.unique_name("sim2real-xsvc-bc11-")[:64]
    ctx.on_cleanup(lambda: _pipe_teardown(ctx, pipes, over))
    got = _refused(lambda: create(over, 11))
    detail = "The configured batch size 11 is greater than the max supported batch size 10 for target sns."
    expected = ("ValidationException", json.dumps(
        {"ValidationErrorFields": [{"Name": "BatchSize", "Message": detail}]}, separators=(",", ":")))
    assert got == expected, f"BatchSize 11 to an SNS topic was answered {got!r}, expected {expected!r}"
    assert _current(pipes, over) == "GONE", "the refused pipe exists after its create was refused"

    at_cap = ctx.unique_name("sim2real-xsvc-bc10-")[:64]
    ctx.on_cleanup(lambda: _pipe_teardown(ctx, pipes, at_cap))
    for attempt in range(8):  # the new role can take a few seconds to become assumable
        try:
            create(at_cap, 10)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    state = _bounded(ctx, "the BatchSize 10 pipe to settle", lambda: (
        s if (s := _current(pipes, at_cap)) in ("RUNNING", "CREATE_FAILED", "STOPPED") else None
    ), 300)
    assert state == "RUNNING", f"the BatchSize 10 pipe settled in {state!r}, expected RUNNING"
    size = pipes.describe_pipe(Name=at_cap)["SourceParameters"]["KinesisStreamParameters"]["BatchSize"]
    assert size == 10, f"DescribePipe reported BatchSize {size!r} for the pipe created with 10"

    payload = {"sku": "kb-10", "qty": 3}
    put = kinesis.put_record(StreamName=stream, PartitionKey="sku-kb-10",
                             Data=json.dumps(payload).encode())

    def published() -> list:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10).get(
            "Messages", [])
        for m in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        return [json.loads(m["Body"]) for m in msgs]

    records = _bounded(ctx, "the record at the topic's subscribed queue", published, 300)
    assert len(records) == 1, f"one put record should publish once, the queue got {records!r}"
    record = records[0]
    assert (record.get("eventSourceARN"), record.get("partitionKey"),
            record.get("sequenceNumber")) == (stream_arn, "sku-kb-10", put["SequenceNumber"]), (
        f"the published record does not name the source stream, key and sequence: {record!r}"
    )
    assert json.loads(base64.b64decode(record["data"])) == payload, (
        f"the published record's data decodes to {base64.b64decode(record['data'])!r}, "
        f"expected {payload!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
