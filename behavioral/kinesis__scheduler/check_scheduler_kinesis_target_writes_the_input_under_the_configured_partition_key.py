"""scheduler-kinesis-target-writes-the-input-under-the-configured-partition-key."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduler-kinesis-target-writes-the-input-under-the-configured-partition-key"
GROUP = "eventing"
SERVICES = ["kinesis", "scheduler"]


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _open_stream(ctx, kinesis, name: str) -> str:
    """A one-shard provisioned stream, ACTIVE, with its delete registered; returns its ARN."""
    kinesis.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    deadline = time.monotonic() + 180
    while True:
        desc = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if desc["StreamStatus"] == "ACTIVE":
            return desc["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} still {desc['StreamStatus']!r} after 180 s")
        time.sleep(2)


def _drop_stream(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _writer_role(ctx, iam, name: str, stream_arn: str) -> str:
    """A role Scheduler may assume that may PutRecord into the one stream; returns its ARN."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="put-record", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="put-record"), "NoSuchEntity"
    ))
    return arn


def _fire_at() -> dt.datetime:
    """A one-time firing instant on a whole minute, one to two minutes from now."""
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=2)).replace(
        second=0, microsecond=0
    )


def _at(fire_at: dt.datetime) -> str:
    return f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})"


def _create_schedule(scheduler, **kwargs) -> dt.datetime:
    """CreateSchedule at a fresh one-time instant per attempt, retried while a just-created role
    is not yet assumable (IAM propagation); returns the instant the schedule fires at."""
    delay = 2.0
    for attempt in range(8):
        fire_at = _fire_at()
        try:
            scheduler.create_schedule(ScheduleExpression=_at(fire_at), **kwargs)
            return fire_at
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume the role" not in err["Message"]:
                raise
            if attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _records(kinesis, stream: str, budget_s: float) -> list:
    """Every record on the stream's single shard, polled until one arrives or the budget ends."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    deadline = time.monotonic() + budget_s
    seen: list = []
    while True:
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        seen.extend(page["Records"])
        it = page["NextShardIterator"]
        if seen and page.get("MillisBehindLatest", 0) == 0:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"no record reached stream {stream!r} within {budget_s:.0f} s")
        time.sleep(2)


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:data-plane", "plane:data",
      "dp:api", "timing:real-time")
def run(ctx) -> None:
    """A one-time schedule with a Kinesis target puts its Input on the stream byte for byte,
    under the PartitionKey it was given, with the scheduled-time token set to the at() instant.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-templated.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_KinesisParameters.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")
    stream = ctx.unique_name("sim2real-xsvc-schkin-")
    role = ctx.unique_name("sim2real-xsvc-schkin-")
    schedule = ctx.unique_name("sim2real-xsvc-schkin-")
    partition_key = f"tenant/{schedule[-8:]}"

    stream_arn = _open_stream(ctx, kinesis, stream)
    role_arn = _writer_role(ctx, iam, role, stream_arn)

    template = json.dumps(
        {"order": schedule, "qty": 3, "at": "<aws.scheduler.scheduled-time>"},
        separators=(",", ":"),
    )
    fire_at = _create_schedule(
        scheduler,
        Name=schedule,
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={
            "Arn": stream_arn,
            "RoleArn": role_arn,
            "Input": template,
            "KinesisParameters": {"PartitionKey": partition_key},
        },
    )
    ctx.on_cleanup(_teardown(
        lambda n=schedule: scheduler.delete_schedule(Name=n), "ResourceNotFoundException"
    ))

    records = _records(kinesis, stream, budget_s=min(240.0, ctx.time_left() - 60))
    keys = sorted({r["PartitionKey"] for r in records})
    assert keys == [partition_key], f"records carried partition keys {keys!r}"
    stamp = fire_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    want = json.dumps(
        {"order": schedule, "qty": 3, "at": stamp}, separators=(",", ":")
    ).encode()
    bodies = {r["Data"] for r in records}
    assert bodies == {want}, f"record data {sorted(bodies)!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
