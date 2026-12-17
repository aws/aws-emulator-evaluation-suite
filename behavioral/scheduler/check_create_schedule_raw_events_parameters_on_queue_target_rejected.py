"""create-schedule-raw-events-parameters-on-queue-target-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-raw-events-parameters-on-queue-target-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` was refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_bus(eb, bus_arn: str, *, gone: bool, budget_s: float = 120.0) -> None:
    """Poll the v2 bus until it is ACTIVE, or until it reads not-found when ``gone``."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = eb.describe_event_bus(EventBusArn=bus_arn).get("State")
            if not gone and last == "ACTIVE":
                return
        except ClientError as exc:
            if gone and exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event bus did not reach {'deletion' if gone else 'ACTIVE'}; last {last!r}")
        time.sleep(2)


def _delete_bus(eb, bus_arn: str) -> None:
    eb.delete_event_bus(EventBusArn=bus_arn)
    _wait_bus(eb, bus_arn, gone=True)


def _delete_group(sch, group: str, budget_s: float = 120.0) -> None:
    """Delete the group and wait until it reads not-found, so no schedule outlives its role."""
    sch.delete_schedule_group(Name=group)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sch.get_schedule_group(Name=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"schedule group {group} still present after {budget_s}s")
        time.sleep(2)


def _create_accepted(sch, kwargs: dict) -> None:
    """CreateSchedule, retrying only while the new role is not yet assumable by the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") != "ValidationException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _delete_queue(sqs, url: str) -> None:
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRawEvents parameters fit only an event bus v2 target: aimed at a queue the schedule is
    refused and never exists, and the same request aimed at the bus is accepted.
    """
    sch = ctx.client("scheduler", config=Config(parameter_validation=False))
    eb = ctx.client("eventbridgev2")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    group = ctx.unique_name("sim2real-rawq-")
    bus_arn = eb.create_event_bus(Name=group, Tags={"sim2real": CHECK})["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_bus(eb, bus_arn), "ResourceNotFoundException"))
    _wait_bus(eb, bus_arn, gone=False)

    role = ctx.unique_name("sim2real-rawq-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    queue_url = sqs.create_queue(QueueName=group, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _delete_queue(sqs, queue_url))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "events:PutRawEvents", "Resource": bus_arn},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="raw-q", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="raw-q"), "NoSuchEntity"
    ))

    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_group(sch, group), "ResourceNotFoundException"))

    def schedule(name: str, arn: str) -> dict:
        return {
            "Name": name,
            "GroupName": group,
            "ScheduleExpression": "rate(1 day)",
            "State": "DISABLED",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": arn,
                "RoleArn": role_arn,
                "Input": json.dumps({"crate": 3}),
                "EventBridgePutRawEventsParameters": {"Metadata": {"dock": "north"}},
            },
        }

    control = ctx.unique_name("sim2real-rawq-ok-")
    _create_accepted(sch, schedule(control, bus_arn))
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=control, GroupName=group), "ResourceNotFoundException"
    ))
    got = sch.get_schedule(Name=control, GroupName=group)["Target"]
    assert got["Arn"] == bus_arn, f"control target reads {got['Arn']!r}, expected the bus"

    name = ctx.unique_name("sim2real-rawq-queue-")
    refused = _refusal(lambda: sch.create_schedule(**schedule(name, queue_arn)))
    expected = (
        "ValidationException",
        "Parameters EventBridgePutRawEventsParameters not supported for the target.",
    )
    assert refused == expected, f"queue target: got {refused!r}, expected {expected!r}"
    absent = _refusal(lambda: sch.get_schedule(Name=name, GroupName=group))
    assert absent == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
        f"the refused schedule must not exist; GetSchedule answered {absent!r}"
    )

    sch.create_schedule(**schedule(name, bus_arn))
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=name, GroupName=group), "ResourceNotFoundException"
    ))
    restored = sch.get_schedule(Name=name, GroupName=group)["Target"]
    assert restored["Arn"] == bus_arn, f"retargeted schedule reads {restored['Arn']!r}, expected the bus"
    meta = restored["EventBridgePutRawEventsParameters"]["Metadata"]
    assert meta == {"dock": "north"}, f"retargeted schedule metadata reads {meta!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
