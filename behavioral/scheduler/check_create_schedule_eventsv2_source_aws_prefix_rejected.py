"""create-schedule-eventsv2-source-aws-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-eventsv2-source-aws-prefix-rejected"
GROUP = "eventsv2-target-validation"
SERVICES = ["scheduler"]

_SOURCE_PATTERN = r"(?=[/\.\-_A-Za-z0-9]+)((?!aws\.).*)|(\$(\.[\w_-]+(\[(\d+|\*)\])*)*)"
_DETAIL_TYPE = "OrderShipped"
_ASSUME_RETRIES = 10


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 10.0))


def _active_bus(ctx, ebv2) -> str:
    """A v2 event bus of the check's own, polled to ACTIVE and deleted at cleanup."""
    bus = ebv2.create_event_bus(
        Name=ctx.unique_name("sim2real-sch-v2src-bus-"),
        ClientToken=ctx.unique_name("sim2real-sch-tok-"),
    )
    arn = bus["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: ebv2.delete_event_bus(EventBusArn=arn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 90.0)
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"event bus stayed {state!r}, never ACTIVE")
        time.sleep(2)


def _role(ctx, iam, bus_arn: str) -> str:
    """An execution role Scheduler may assume, allowed to put events on the check's bus only."""
    name = ctx.unique_name("sim2real-sch-v2src-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="put-events", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-events"),
                             "NoSuchEntity"))
    return arn


def _create_once_role_assumable(sch, **kwargs) -> dict:
    """CreateSchedule, retried while a just-created role is not yet assumable by Scheduler."""
    for attempt in range(_ASSUME_RETRIES):
        try:
            return sch.create_schedule(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err["Message"]:
                raise
            if attempt == _ASSUME_RETRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule refuses an event bus v2 target whose Source starts with `aws.` and stores
    nothing, while the neighbouring Source `aws-...` is stored and read back unchanged.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_EventBridgePutEventsV2Parameters.html
    """
    sch = ctx.client("scheduler")
    bus_arn = _active_bus(ctx, ctx.client("eventbridgev2"))
    role_arn = _role(ctx, ctx.client("iam"), bus_arn)

    def request(name: str, source: str) -> dict:
        return {
            "Name": name, "ScheduleExpression": "rate(7 days)", "State": "DISABLED",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": bus_arn, "RoleArn": role_arn, "Input": json.dumps({"ok": True}),
                       "EventBridgePutEventsV2Parameters": {"DetailType": _DETAIL_TYPE,
                                                            "Source": source}},
        }

    legal_name = ctx.unique_name("sim2real-sch-v2src-ok-")
    legal_source = "aws-orders.shipping"
    created = _create_once_role_assumable(sch, **request(legal_name, legal_source))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=legal_name),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:scheduler:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"schedule/default/{re.escape(legal_name)}", created["ScheduleArn"]), (
        f"ScheduleArn {created['ScheduleArn']!r} does not name the default group and the schedule")
    stored = sch.get_schedule(Name=legal_name)["Target"].get("EventBridgePutEventsV2Parameters")
    assert stored == {"DetailType": _DETAIL_TYPE, "Source": legal_source}, (
        f"GetSchedule returned v2 parameters {stored!r}, expected the Source {legal_source!r}")

    refused_name = ctx.unique_name("sim2real-sch-v2src-bad-")
    refused_source = "aws.orders.shipping"
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=refused_name),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: sch.create_schedule(**request(refused_name, refused_source)))
    expected = ("ValidationException",
                f"1 validation error detected: Value '{refused_source}' at "
                f"'target.eventBridgePutEventsV2Parameters.source' failed to satisfy constraint: "
                f"Member must satisfy regular expression pattern: {_SOURCE_PATTERN}")
    assert got == expected, f"an `aws.` Source was answered {got!r}, expected {expected!r}"

    absent = _refusal(lambda: sch.get_schedule(Name=refused_name))
    assert absent == ("ResourceNotFoundException", f"Schedule {refused_name} does not exist."), (
        f"the refused schedule reads back as {absent!r}, expected it not to exist")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
