"""pipes-dynamodb-stream-batch-size-above-sqs-target-cap-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-dynamodb-stream-batch-size-above-sqs-target-cap-rejected"
GROUP = "stream-source"
SERVICES = ["dynamodb", "pipes", "sqs"]

_AT_REST = {"RUNNING", "STOPPED", "CREATE_FAILED", "UPDATE_FAILED", "START_FAILED", "STOP_FAILED"}


def _tolerate_absent(undo, *absent: str):
    """Cleanup that returns when the resource is already gone and raises any other error."""

    def fire() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return fire


def _refused_with(fn) -> tuple[str, str]:
    """Error code and message ``fn`` raised; a success fails the check with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted although a refusal was expected: {out!r}")


def _at_rest(pipes, name: str, budget_s: float = 300.0) -> str:
    """Wait until the pipe is no longer transitioning and return that state."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = pipes.describe_pipe(Name=name)["CurrentState"]
        if last in _AT_REST:
            return last
        time.sleep(5)
    raise AssertionError(f"pipe {name} was still {last!r} when {budget_s} s ran out")


def _delete_pipe(pipes, name: str) -> None:
    """Delete the pipe once it is at rest and confirm DescribePipe no longer finds it."""
    try:
        _at_rest(pipes, name)
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"pipe {name} survived 180 s after its DeletePipe")


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:eventing",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A DynamoDB stream pipe into SQS is refused BatchSize 11, over the SQS target's batch of 10,
    and no pipe exists, while BatchSize 10 on the same stream and queue runs and delivers.
    """
    ddb = ctx.client("dynamodb")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    table = ctx.unique_name("sim2real-xsvc-bsz-")[:255]
    stream_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "KEYS_ONLY"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["LatestStreamArn"]
    ctx.on_cleanup(
        _tolerate_absent(lambda: _remove_table(ddb, table), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    dest_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-bszq-")[:80], tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _tolerate_absent(
            lambda: sqs.delete_queue(QueueUrl=dest_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    dest_arn = sqs.get_queue_attributes(QueueUrl=dest_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-bszrole-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "pipes.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-stream-send-queue",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "dynamodb:DescribeStream",
                            "dynamodb:GetRecords",
                            "dynamodb:GetShardIterator",
                            "dynamodb:ListStreams",
                        ],
                        "Resource": "*",
                    },
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dest_arn},
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _tolerate_absent(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-stream-send-queue"),
            "NoSuchEntity",
        )
    )
    # fixed-wait: IAM exposes no signal for when a new role becomes assumable by the service.
    time.sleep(10)

    over = ctx.unique_name("sim2real-xsvc-bsz11-")[:64]
    ctx.on_cleanup(lambda: _delete_pipe(pipes, over))
    code, message = _refused_with(
        lambda: pipes.create_pipe(
            Name=over,
            RoleArn=role_arn,
            Source=stream_arn,
            SourceParameters={
                "DynamoDBStreamParameters": {"StartingPosition": "TRIM_HORIZON", "BatchSize": 11}
            },
            Target=dest_arn,
            DesiredState="STOPPED",
            Tags={"sim2real": CHECK},
        )
    )
    detail = "The configured batch size 11 is greater than the max supported batch size 10 for target sqs."
    expected = json.dumps(
        {"ValidationErrorFields": [{"Name": "BatchSize", "Message": detail}]},
        separators=(",", ":"),
    )
    assert (code, message) == ("ValidationException", expected), (
        f"BatchSize 11 into an SQS target was answered {code!r}: {message!r}"
    )
    missing = _refused_with(lambda: pipes.describe_pipe(Name=over))
    assert missing == ("NotFoundException", f"Pipe {over} does not exist."), (
        f"the refused pipe read back as {missing!r}"
    )

    at_cap = ctx.unique_name("sim2real-xsvc-bsz10-")[:64]
    pipes.create_pipe(
        Name=at_cap,
        RoleArn=role_arn,
        Source=stream_arn,
        SourceParameters={
            "DynamoDBStreamParameters": {"StartingPosition": "TRIM_HORIZON", "BatchSize": 10}
        },
        Target=dest_arn,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_pipe(pipes, at_cap))
    state = _at_rest(pipes, at_cap)
    assert state == "RUNNING", f"the BatchSize 10 pipe settled in {state!r}, not RUNNING"
    described = pipes.describe_pipe(Name=at_cap)["SourceParameters"]["DynamoDBStreamParameters"]
    assert described["BatchSize"] == 10, f"DescribePipe reported BatchSize {described!r}"

    written = ctx.unique_name("row-")
    ddb.put_item(TableName=table, Item={"id": {"S": written}})
    deadline = time.monotonic() + 300
    got: list = []
    while not got and time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=dest_url, MaxNumberOfMessages=10, WaitTimeSeconds=10
        ).get("Messages", [])
    assert got, "the BatchSize 10 pipe delivered nothing to the queue within 300 s"
    record = json.loads(got[0]["Body"])
    assert (record.get("eventName"), record["dynamodb"].get("Keys")) == (
        "INSERT",
        {"id": {"S": written}},
    ), f"the delivered record was not the written item's insert: {record!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
