"""kinesis-target-partition-key-at-256-delivered-and-257-refused-on-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-partition-key-at-256-delivered-and-257-refused-on-update"
GROUP = "kinesis-target"
SERVICES = ["kinesis", "scheduler"]

_ROLE_NOT_READY = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The Error ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_schedule_and_wait(sch, name: str, group: str) -> None:
    """Delete the schedule and read until it is gone, so its role outlives it."""
    try:
        sch.delete_schedule(Name=name, GroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(15):
        try:
            sch.get_schedule(Name=name, GroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule {name} still readable 30 s after its delete")


def _delete_role(iam, role: str, policy: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
        lambda: iam.delete_role(RoleName=role),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _at_expression(lead_s: float) -> str:
    """A one-time ``at()`` expression ``lead_s`` seconds from now, in UTC."""
    return "at(" + time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + lead_s)) + ")"


def _create_with_role_retry(sch, build) -> str:
    """CreateSchedule from ``build(expression)``, retried only while the new role is not yet
    assumable (IAM propagation); the fire time is recomputed per attempt. Returns the expression.
    """
    delay = 2.0
    for attempt in range(10):
        expression = _at_expression(90)
        try:
            sch.create_schedule(**build(expression))
            return expression
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _ROLE_NOT_READY or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable: the last attempt either returns or raises")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A one-time schedule with a 256-character Kinesis partition key writes a record carrying
    that key and its input; an update to a 257-character key is refused, keeping the stored key.
    """
    iam = ctx.client("iam")
    kin = ctx.client("kinesis")
    sch = ctx.client("scheduler")

    stream = ctx.unique_name("sim2real-behav-pk-stream-")
    role = ctx.unique_name("sim2real-behav-pk-role-")
    group = ctx.unique_name("sim2real-behav-pk-grp-")
    name = ctx.unique_name("sim2real-behav-pk-")
    policy = "write-records"
    key_at_limit = "p" * 255 + "q"
    key_over_limit = key_at_limit + "r"
    payload = json.dumps({"order": name, "kind": "partition-key-limit"})

    kin.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    kin.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    summary = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role, policy))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord",
                           "Resource": stream_arn}],
        }),
    )

    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"
    ))

    def target(key: str) -> dict:
        return {"Arn": stream_arn, "RoleArn": role_arn, "Input": payload,
                "KinesisParameters": {"PartitionKey": key}}

    def request(expression: str, key: str) -> dict:
        return {"Name": name, "GroupName": group, "ScheduleExpression": expression,
                "ScheduleExpressionTimezone": "UTC", "FlexibleTimeWindow": {"Mode": "OFF"},
                "State": "ENABLED", "Target": target(key)}

    # A one-time schedule 90 s ahead, so the wait always spans the full fire delay.
    fire_at = _create_with_role_retry(sch, lambda expression: request(expression, key_at_limit))
    ctx.on_cleanup(lambda: _delete_schedule_and_wait(sch, name, group))

    # Positive control at the limit: the record on the stream carries the 256-character key.
    shard_id = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    iterator = kin.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    records = []
    pause = 2.0
    deadline = time.monotonic() + min(240.0, max(ctx.time_left() - 60.0, 10.0))
    while not records:
        page = kin.get_records(ShardIterator=iterator, Limit=10)
        records = page["Records"]
        iterator = page["NextShardIterator"]
        if not records:
            assert time.monotonic() < deadline, (
                f"no record reached stream {stream} from the schedule set to {fire_at} in time"
            )
            time.sleep(pause)
            pause = min(pause * 1.3, 6.0)
    first = records[0]
    assert first["PartitionKey"] == key_at_limit, (
        f"the delivered record's partition key has {len(first['PartitionKey'])} characters "
        f"and differs from the 256-character key configured: {first['PartitionKey']!r}"
    )
    assert first["Data"].decode("utf-8") == payload, (
        f"the delivered record's data is {first['Data']!r}, expected the schedule input {payload!r}"
    )

    # Break one thing: the same update with a 257-character key.
    err = _refusal(lambda: sch.update_schedule(**request(fire_at, key_over_limit)))
    assert err.get("Code") == "ValidationException", (
        f"a 257-character partition key was refused with {err.get('Code')!r}, "
        f"expected ValidationException"
    )
    expected = (
        f"1 validation error detected: Value '{key_over_limit}' at "
        f"'target.kinesisParameters.partitionKey' failed to satisfy constraint: "
        f"Member must have length less than or equal to 256"
    )
    assert err.get("Message") == expected, (
        f"expected message {expected!r}, got {err.get('Message')!r}"
    )

    stored = sch.get_schedule(Name=name, GroupName=group)["Target"]
    kept = stored.get("KinesisParameters", {}).get("PartitionKey")
    assert kept == key_at_limit, (
        f"after the refused update the stored partition key is {kept!r}, "
        f"expected the 256-character key to remain"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
