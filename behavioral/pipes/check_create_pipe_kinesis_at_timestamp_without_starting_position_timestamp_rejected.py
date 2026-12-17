"""create-pipe-kinesis-at-timestamp-without-starting-position-timestamp-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pipe-kinesis-at-timestamp-without-starting-position-timestamp-rejected"
GROUP = "stream-position"
SERVICES = ["pipes"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _delete_stream(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    kinesis.get_waiter("stream_not_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _delete_pipe(pipes, name: str) -> None:
    """Delete the pipe once no change is in flight, then wait until it is gone."""
    for attempt in range(10):
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
            if state in ("CREATING", "UPDATING", "STARTING", "STOPPING"):
                time.sleep(min(2 ** attempt, 10))
                continue
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still present 180 s into its teardown")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatePipe on a Kinesis source refuses StartingPosition AT_TIMESTAMP with no
    StartingPositionTimestamp and creates nothing; the same request carrying a timestamp is accepted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-katts-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_stream(kinesis, stream))
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}", stream_arn
    ), f"StreamARN for {stream} has an unexpected form: {stream_arn!r}"

    # The control's timestamp is a moment the stream really holds: one record's arrival time.
    for attempt in range(8):
        try:
            put = kinesis.put_record(StreamName=stream, Data=b'{"seq": 1}', PartitionKey="p")
            break
        except ClientError as exc:
            # A stream just reported ACTIVE can still be unknown to the data plane for a moment.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    record = kinesis.get_records(
        ShardIterator=kinesis.get_shard_iterator(
            StreamName=stream, ShardId=put["ShardId"], ShardIteratorType="AT_SEQUENCE_NUMBER",
            StartingSequenceNumber=put["SequenceNumber"],
        )["ShardIterator"],
        Limit=1,
    )["Records"]
    assert len(record) == 1, f"reading the record just put returned {len(record)} records"
    arrived = record[0]["ApproximateArrivalTimestamp"]

    queue = ctx.unique_name("sim2real-katts-tgt-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}", queue_arn), (
        f"QueueArn for {queue} has an unexpected form: {queue_arn!r}"
    )

    role_name = ctx.unique_name("sim2real-katts-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form for {role_name}: {role_arn!r}"
    )

    def _drop_role() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="pipe"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(RoleName=role_name, PolicyName="pipe", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                    "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:ListStreams",
                ],
                "Resource": stream_arn,
            },
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
        ],
    }))

    name = ctx.unique_name("sim2real-katts-")

    def create(position: dict):
        return pipes.create_pipe(
            Name=name, RoleArn=role_arn, Source=stream_arn, Target=queue_arn, DesiredState="STOPPED",
            SourceParameters={"KinesisStreamParameters": {"BatchSize": 1, **position}},
            Tags={"sim2real": CHECK},
        )

    got = _error(lambda: create({"StartingPosition": "AT_TIMESTAMP"}))
    assert got == (
        "ValidationException",
        '{"ValidationErrorFields":[{"Name":"SourceParameters.KinesisStreamParameters.StartingPositionTimestamp",'
        '"Message":"Missing required parameter."}]}',
    ), f"AT_TIMESTAMP with no StartingPositionTimestamp gave {got!r}"
    absent = _error(lambda: pipes.describe_pipe(Name=name))
    assert absent == ("NotFoundException", f"Pipe {name} does not exist."), (
        f"after the refused CreatePipe DescribePipe gave {absent!r}"
    )

    # Positive control: the identical request with the timestamp added.
    for attempt in range(8):
        try:
            create({"StartingPosition": "AT_TIMESTAMP", "StartingPositionTimestamp": arrived})
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_pipe(pipes, name))
    deadline = time.monotonic() + 240
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "STOPPED":
            break
        if desc["CurrentState"].endswith("FAILED"):
            raise AssertionError(f"the control pipe reached {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the control pipe is still {desc['CurrentState']!r} after 240 s")
        time.sleep(2)
    stored = desc["SourceParameters"]["KinesisStreamParameters"]
    assert stored["StartingPosition"] == "AT_TIMESTAMP", f"StartingPosition read back as {stored!r}"
    assert int(stored["StartingPositionTimestamp"].timestamp()) == int(arrived.timestamp()), (
        f"StartingPositionTimestamp read back as {stored['StartingPositionTimestamp'].isoformat()!r}, "
        f"sent {arrived.isoformat()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
