"""kinesis-source-failed-record-dead-letters-through-an-sns-topic-with-its-sequence-number."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-failed-record-dead-letters-through-an-sns-topic-with-its-sequence-number"
GROUP = "cross-service"
SERVICES = ["kinesis", "pipes", "sns"]

_MARK = {"sim2real": "kinesis-sns-dead-letter"}
_HANDLER = "def handler(event, context):\n    raise RuntimeError('this target refuses every batch')\n"


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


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


def _until(ctx, what: str, probe, cap_s: float):
    """Poll ``probe()`` until it returns something truthy, within cap_s and the run's time left."""
    deadline = time.monotonic() + min(cap_s, max((ctx.time_left() or 900.0) - 30, 5))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(2)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _drop_role(iam, role: str, policy: str | None) -> None:
    if policy:
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _pipe_state(pipes, name: str) -> str:
    try:
        return pipes.describe_pipe(Name=name)["CurrentState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _drop_pipe(ctx, pipes, name: str) -> None:
    _teardown(lambda: pipes.delete_pipe(Name=name), "NotFoundException")()
    _until(ctx, f"pipe {name} to be deleted", lambda: _pipe_state(pipes, name) == "GONE", 240)


def _drop_stream(ctx, kinesis, name: str) -> None:
    _teardown(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")()

    def gone() -> bool:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(ctx, f"stream {name} to be deleted", gone, 180)


def _receive(sqs, url: str, wait_s: int) -> list:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s).get(
        "Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis record whose target fails, with retries exhausted, is published to the pipe's SNS
    dead-letter topic once, as a record naming the pipe and the record's own shard and sequence number.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_DeadLetterConfig.html
    """
    kinesis = ctx.client("kinesis")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-xsvc-dlks-")[:120]
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_MARK)
    ctx.on_cleanup(lambda: _drop_stream(ctx, kinesis, stream))
    summary = _until(ctx, "the stream to become ACTIVE", lambda: (
        s if (s := kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"])[
            "StreamStatus"] == "ACTIVE" else None
    ), 180)
    stream_arn = summary["StreamARN"]

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-dltp-")[:200],
                                 Tags=[{"Key": k, "Value": v} for k, v in _MARK.items()])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-dlsub-")[:80], tags=_MARK)[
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
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    fn = ctx.unique_name("sim2real-xsvc-dlfn-")[:64]
    fn_role = ctx.unique_name("sim2real-xsvc-dlfr-")[:64]
    fn_role_arn = iam.create_role(RoleName=fn_role, AssumeRolePolicyDocument=_trust(
        "lambda.amazonaws.com"), Tags=[{"Key": k, "Value": v} for k, v in _MARK.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, fn_role, None))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(8):  # a new execution role can take a few seconds to become assumable
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=fn_role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-dlpr-")[:64]
    policy = "pipe-access"
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust(
        "pipes.amazonaws.com"), Tags=[{"Key": k, "Value": v} for k, v in _MARK.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards",
                        "kinesis:SubscribeToShard"]},
            {"Effect": "Allow", "Resource": fn_arn, "Action": "lambda:InvokeFunction"},
            {"Effect": "Allow", "Resource": topic_arn, "Action": "sns:Publish"},
        ],
    }))

    pipe = ctx.unique_name("sim2real-xsvc-dlpp-")[:64]
    source_params = {"KinesisStreamParameters": {
        "StartingPosition": "TRIM_HORIZON", "BatchSize": 1, "MaximumRetryAttempts": 0,
        "DeadLetterConfig": {"Arn": topic_arn},
    }}
    for attempt in range(8):  # the new pipe role can take a few seconds to become assumable
        try:
            pipe_arn = pipes.create_pipe(Name=pipe, RoleArn=role_arn, Source=stream_arn,
                                         Target=fn_arn, SourceParameters=source_params,
                                         Tags=_MARK)["Arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _drop_pipe(ctx, pipes, pipe))
    state = _until(ctx, "the pipe to settle", lambda: (
        s if (s := _pipe_state(pipes, pipe)) in ("RUNNING", "CREATE_FAILED", "STOPPED") else None
    ), 300)
    assert state == "RUNNING", f"the pipe settled in {state!r}, expected RUNNING"

    put = kinesis.put_record(StreamName=stream, PartitionKey="order-7",
                             Data=json.dumps({"order": 7}).encode())
    put_at = time.monotonic()

    letters = _until(ctx, "a dead letter at the topic's subscribed queue",
                     lambda: _receive(sqs, url, 10), 300)
    latency_s = time.monotonic() - put_at
    # Calibrated window: a second dead letter is held absent for three times this run's own
    # put-to-first-letter latency, so a slower duplicate cannot land after the hold ends.
    hold_s = max(3 * latency_s, 10)
    assert (ctx.time_left() or 900.0) > hold_s + 20, (
        f"the run has {(ctx.time_left() or 900.0):.0f}s left, too little to hold a {hold_s:.0f}s window"
    )
    hold_end = time.monotonic() + hold_s
    while time.monotonic() < hold_end:
        letters += _receive(sqs, url, max(1, min(20, int(hold_end - time.monotonic()))))
    assert len(letters) == 1, (
        f"one failing record with MaximumRetryAttempts=0 must dead-letter once; got {letters!r}"
    )
    depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    counts = (depth["ApproximateNumberOfMessages"], depth["ApproximateNumberOfMessagesNotVisible"])
    assert counts == ("0", "0"), (
        f"the subscribed queue counts (visible, in flight) {counts!r} after the hold, expected none"
    )
    letter = letters[0]
    assert letter.get("context") == {
        "partnerResourceArn": pipe_arn, "condition": "RetryAttemptsExhausted"}, (
        f"the dead letter's context was {letter.get('context')!r}, expected this pipe and "
        f"RetryAttemptsExhausted"
    )
    info = letter.get("KinesisBatchInfo") or {}
    got = (info.get("streamArn"), info.get("shardId"), info.get("startSequenceNumber"),
           info.get("endSequenceNumber"), info.get("batchSize"))
    want = (stream_arn, put["ShardId"], put["SequenceNumber"], put["SequenceNumber"], 1)
    assert got == want, (
        f"KinesisBatchInfo (stream, shard, start, end, size) was {got!r}, expected the put record's "
        f"{want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
