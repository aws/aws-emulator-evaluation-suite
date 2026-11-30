"""kinesis-source-automatic-bisect-isolates-a-throwing-record-to-the-dead-letter-queue."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-automatic-bisect-isolates-a-throwing-record-to-the-dead-letter-queue"
GROUP = "error-propagation"
SERVICES = ["kinesis", "lambda", "pipes", "sqs"]

_GOOD = ["rec-alpha", "rec-bravo", "rec-delta"]
_BAD = "rec-charlie"

# Reports each batch it receives to its own queue, then throws when the batch holds the bad key.
_HANDLER = """
import json
import os

import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    keys = [r["partitionKey"] for r in event]
    seqs = [r["sequenceNumber"] for r in event]
    threw = os.environ["BAD_KEY"] in keys
    _sqs.send_message(
        QueueUrl=os.environ["TRACE_URL"],
        MessageBody=json.dumps({"keys": keys, "seqs": seqs, "threw": threw}),
    )
    if threw:
        raise RuntimeError("batch carries the record this function refuses")
    return {}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _role(iam, ctx, prefix: str, principal: str, statements: list) -> dict:
    """A role ``principal`` may assume, carrying ``statements`` inline; its delete is registered."""
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity"))
    return role


def _queue(sqs, ctx, prefix: str) -> tuple[str, str]:
    """A fresh standard queue's URL and ARN; its delete is registered."""
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix)[:80],
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, arn["QueueArn"]


def _drain(sqs, url: str, seen: dict) -> None:
    """Move every message on ``url`` into ``seen`` keyed by MessageId, deleting what it read."""
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", [])
        if not msgs:
            return
        for m in msgs:
            seen[m["MessageId"]] = json.loads(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _budget_s(ctx, cap: float) -> float:
    """``cap`` seconds, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _delete_pipe(ctx, pipes, name: str) -> None:
    """Delete the pipe and wait until a describe no longer finds it."""
    pipes.delete_pipe(Name=name)
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name!r} still present after its delete")


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With AUTOMATIC_BISECT, a Kinesis batch its target function throws on is halved and retried until
    the one throwing record stands alone: the other records succeed in smaller batches and only that
    record reaches the dead-letter queue.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-kinesis.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    kinesis = ctx.client("kinesis")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")

    trace_url, trace_arn = _queue(sqs, ctx, "sim2real-xsvc-trace-")
    dlq_url, dlq_arn = _queue(sqs, ctx, "sim2real-xsvc-dlq-")

    # Both roles exist before the stream and function are made, so their policies have had that
    # long to propagate before the pipe first uses them.
    partition = dlq_arn.split(":")[1]
    stream = ctx.unique_name("sim2real-xsvc-bisect-")[:128]
    fn_name = ctx.unique_name("sim2real-xsvc-bisect-fn-")[:64]
    own_stream_arn = f"arn:{partition}:kinesis:{ctx.region}:{ctx.account}:stream/{stream}"
    own_fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    pipe_role = _role(iam, ctx, "sim2real-xsvc-pipe-", "pipes.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                    "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"],
         "Resource": own_stream_arn},
        {"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": own_fn_arn},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn},
    ])
    fn_role = _role(iam, ctx, "sim2real-xsvc-fn-", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": trace_arn},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": "*"},
    ])

    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert stream_arn == own_stream_arn, (
        f"stream ARN {stream_arn!r} differs from its documented form {own_stream_arn!r}")

    # All four records sit on the shard before the pipe exists, so its first read from
    # TRIM_HORIZON takes them as one batch of four.
    order = [_GOOD[0], _GOOD[1], _BAD, _GOOD[2]]
    records = [{"Data": json.dumps({"key": k}).encode(), "PartitionKey": k} for k in order]
    for attempt in range(8):
        try:
            put = kinesis.put_records(StreamARN=stream_arn, Records=records)
            break
        except ClientError as exc:
            # A just-active stream can briefly be unknown to the data plane.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert put.get("FailedRecordCount", 0) == 0, f"put_records left failures: {put['Records']!r}"
    seq_of = {k: r["SequenceNumber"] for k, r in zip(order, put["Records"])}

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Role=fn_role["Arn"],
                Handler="index.handler", Code={"ZipFile": _zip(_HANDLER)}, Timeout=30,
                Environment={"Variables": {"TRACE_URL": trace_url, "BAD_KEY": _BAD}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert fn_arn == own_fn_arn, (
        f"function ARN {fn_arn!r} differs from its documented form {own_fn_arn!r}")

    pipe = ctx.unique_name("sim2real-xsvc-bisect-")[:64]
    for attempt in range(8):
        try:
            pipes.create_pipe(
                Name=pipe, RoleArn=pipe_role["Arn"], Source=stream_arn, Target=fn_arn,
                DesiredState="RUNNING",
                SourceParameters={"KinesisStreamParameters": {
                    "StartingPosition": "TRIM_HORIZON",
                    "BatchSize": 4,
                    "MaximumBatchingWindowInSeconds": 1,
                    "MaximumRetryAttempts": 1,
                    "OnPartialBatchItemFailure": "AUTOMATIC_BISECT",
                    "DeadLetterConfig": {"Arn": dlq_arn},
                }},
                TargetParameters={"LambdaFunctionParameters": {
                    "InvocationType": "REQUEST_RESPONSE"}},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_pipe(ctx, pipes, pipe), "NotFoundException"))

    deadline = time.monotonic() + _budget_s(ctx, 240)
    while True:
        desc = pipes.describe_pipe(Name=pipe)
        state = desc["CurrentState"]
        if state in ("RUNNING", "CREATE_FAILED", "START_FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == "RUNNING", (
        f"pipe reached {state!r}, expected RUNNING; reason {desc.get('StateReason')!r}")

    batches: dict = {}
    letters: dict = {}
    good = set(_GOOD)
    wait_s = _budget_s(ctx, 300)
    deadline = time.monotonic() + wait_s
    while True:
        _drain(sqs, trace_url, batches)
        _drain(sqs, dlq_url, letters)
        succeeded = {k for b in batches.values() if not b["threw"] for k in b["keys"]}
        if letters and good <= succeeded:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {wait_s:.0f}s the function saw {list(batches.values())!r} and the dead-letter "
                f"queue held {list(letters.values())!r}; expected every good record to succeed "
                f"and one dead letter")
        time.sleep(2)

    full = sorted(order)
    threw = [sorted(b["keys"]) for b in batches.values() if b["threw"]]
    passed = [sorted(b["keys"]) for b in batches.values() if not b["threw"]]
    assert full in threw, (
        f"the function never received the four records as one batch; failed batches {threw!r}")
    assert [_BAD] in threw, (
        f"bisecting never isolated the throwing record in a batch of its own; failed batches "
        f"{threw!r}")
    assert all(_BAD not in b and len(b) < len(order) for b in passed), (
        f"each succeeding batch must be a part of the bisected batch without the throwing "
        f"record; succeeding batches {passed!r}")
    assert {k for b in passed for k in b} == good, (
        f"every good record, and only those, must succeed after the split; succeeding batches "
        f"{passed!r}, expected the records {sorted(_GOOD)!r}")

    # A last look at the dead-letter queue: only the isolated record is ever dead-lettered.
    _drain(sqs, dlq_url, letters)
    assert len(letters) == 1, f"expected one dead letter, got {list(letters.values())!r}"
    info = next(iter(letters.values())).get("KinesisBatchInfo")
    assert isinstance(info, dict), f"dead letter carries no KinesisBatchInfo: {letters!r}"
    assert info.get("batchSize") == 1, (
        f"dead letter batchSize was {info.get('batchSize')!r}, expected 1: only the isolated "
        f"record is dead-lettered")
    assert info.get("startSequenceNumber") == seq_of[_BAD] == info.get("endSequenceNumber"), (
        f"dead letter covers {info.get('startSequenceNumber')!r}..{info.get('endSequenceNumber')!r}"
        f", expected exactly the throwing record's sequence number {seq_of[_BAD]!r}")
    assert info.get("streamArn") == stream_arn, (
        f"dead letter names stream {info.get('streamArn')!r}, expected the pipe's source")

    _delete_pipe(ctx, pipes, pipe)
    try:
        pipes.describe_pipe(Name=pipe)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
        want = ("NotFoundException", f"Pipe {pipe} does not exist.")
        assert got == want, f"describe of the deleted pipe gave {got!r}, expected {want!r}"
    else:
        raise AssertionError("describe_pipe still found the pipe after its delete completed")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
