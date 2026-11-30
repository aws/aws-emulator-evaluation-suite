"""pipes-dynamodb-stream-delivers-each-change-kind-with-its-images."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-dynamodb-stream-delivers-each-change-kind-with-its-images"
GROUP = "stream-source"
SERVICES = ["dynamodb", "pipes", "sqs"]

_STEADY = {"RUNNING", "STOPPED", "CREATE_FAILED", "UPDATE_FAILED", "START_FAILED", "STOP_FAILED"}


def _ignore_missing(undo, *missing: str):
    """Teardown returning on the resource's not-found codes and raising on every other error."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return act


def _steady_state(pipes, name: str, budget_s: float = 300.0) -> str:
    """CurrentState once the pipe stops transitioning; raises when it never does."""
    deadline = time.monotonic() + budget_s
    current = None
    while time.monotonic() < deadline:
        current = pipes.describe_pipe(Name=name)["CurrentState"]
        if current in _STEADY:
            return current
        time.sleep(5)
    raise AssertionError(f"pipe {name} remained {current!r} for {budget_s} s")


def _retire_pipe(pipes, name: str) -> None:
    """Delete a settled pipe and wait for DescribePipe to stop finding it."""
    try:
        _steady_state(pipes, name)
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
    raise AssertionError(f"DeletePipe left {name} in place for 180 s")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:eventing",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A pipe from a NEW_AND_OLD_IMAGES stream delivers an insert, a modify and a remove of one
    item to SQS, in stream sequence order, each carrying exactly the images its change produced.
    """
    ddb = ctx.client("dynamodb")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    table = ctx.unique_name("sim2real-xsvc-chg-")[:255]
    stream_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["LatestStreamArn"]
    ctx.on_cleanup(_ignore_missing(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    inbox_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-chgq-")[:80], tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _ignore_missing(
            lambda: sqs.delete_queue(QueueUrl=inbox_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    inbox_arn = sqs.get_queue_attributes(QueueUrl=inbox_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-chgrole-")[:64]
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
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="stream-to-queue",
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
                        ],
                        "Resource": stream_arn,
                    },
                    {"Effect": "Allow", "Action": "dynamodb:ListStreams", "Resource": "*"},
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": inbox_arn},
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _ignore_missing(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="stream-to-queue"),
            "NoSuchEntity",
        )
    )
    # fixed-wait: IAM exposes no signal for when a new role becomes assumable by the service.
    time.sleep(10)

    pipe = ctx.unique_name("sim2real-xsvc-chgpipe-")[:64]
    pipes.create_pipe(
        Name=pipe,
        RoleArn=role_arn,
        Source=stream_arn,
        SourceParameters={
            "DynamoDBStreamParameters": {"StartingPosition": "TRIM_HORIZON", "BatchSize": 1}
        },
        Target=inbox_arn,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _retire_pipe(pipes, pipe))
    state = _steady_state(pipes, pipe)
    assert state == "RUNNING", f"the stream pipe settled in {state!r}, not RUNNING"

    item_key = ctx.unique_name("item-")
    key = {"pk": {"S": item_key}}
    ddb.put_item(TableName=table, Item={**key, "stage": {"S": "packed"}})
    ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET stage = :s",
        ExpressionAttributeValues={":s": {"S": "shipped"}},
    )
    ddb.delete_item(TableName=table, Key=key)

    # Delivery is at least once, so a redelivered record is folded in by its eventID.
    by_event: dict = {}
    deadline = time.monotonic() + 300
    while len(by_event) < 3 and time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=inbox_url, MaxNumberOfMessages=10, WaitTimeSeconds=10
        ).get("Messages", [])
        for msg in batch:
            record = json.loads(msg["Body"])
            by_event[record["eventID"]] = record
            sqs.delete_message(QueueUrl=inbox_url, ReceiptHandle=msg["ReceiptHandle"])
    assert len(by_event) == 3, (
        f"expected three distinct change records, received {len(by_event)}: "
        f"{sorted(r.get('eventName') for r in by_event.values())!r}"
    )

    ordered = sorted(by_event.values(), key=lambda r: int(r["dynamodb"]["SequenceNumber"]))
    kinds = [r["eventName"] for r in ordered]
    assert kinds == ["INSERT", "MODIFY", "REMOVE"], (
        f"records in stream sequence order were {kinds!r}"
    )
    for r in ordered:
        assert (r["eventSource"], r["eventSourceARN"], r["dynamodb"]["Keys"]) == (
            "aws:dynamodb",
            stream_arn,
            key,
        ), f"{r['eventName']} record did not name its stream and item: {r!r}"
        assert r["dynamodb"]["StreamViewType"] == "NEW_AND_OLD_IMAGES", (
            f"{r['eventName']} record carried view type {r['dynamodb'].get('StreamViewType')!r}"
        )

    insert, modify, remove = (r["dynamodb"] for r in ordered)
    packed = {**key, "stage": {"S": "packed"}}
    shipped = {**key, "stage": {"S": "shipped"}}
    images = [
        (insert.get("OldImage"), insert.get("NewImage")),
        (modify.get("OldImage"), modify.get("NewImage")),
        (remove.get("OldImage"), remove.get("NewImage")),
    ]
    assert images == [(None, packed), (packed, shipped), (shipped, None)], (
        f"(old, new) images per change were {images!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
