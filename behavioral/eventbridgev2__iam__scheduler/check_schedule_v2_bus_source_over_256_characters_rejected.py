"""schedule-v2-bus-source-over-256-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'schedule-v2-bus-source-over-256-characters-rejected'
GROUP = 'rejected'
SERVICES = ['eventbridgev2', 'iam', 'scheduler']

_DETAIL_TYPE = "Parcel Sorted"
# 256 characters: the longest source the templated v2 target admits.
_SOURCE_AT_LIMIT = "com.example.sorting-hub." + "r" * (256 - 24)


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _bus_state(evb, arn: str) -> str:
    return evb.describe_event_bus(EventBusArn=arn)["State"]


def _wait_bus_active(ctx, evb, arn: str) -> None:
    deadline = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 900.0) - 90.0))
    while True:
        state = _bus_state(evb, arn)
        if state == "ACTIVE":
            return
        assert state != "CREATE_FAILED", f"event bus reached {state!r}, not ACTIVE"
        assert time.monotonic() < deadline, f"event bus still {state!r} at its deadline"
        time.sleep(2)


def _delete_bus(evb, arn: str) -> None:
    """Delete the bus and wait until a read no longer finds it."""
    try:
        evb.delete_event_bus(EventBusArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45.0
    while True:
        try:
            state = _bus_state(evb, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event bus still {state!r} 45 s after its delete")
        time.sleep(2)


def _create_with_iam_retry(sch, **kwargs) -> dict:
    """CreateSchedule, retried a bounded number of times while the new role propagates in IAM."""
    for attempt in range(8):
        try:
            return sch.create_schedule(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "role" not in msg.lower():
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schedule on an event bus v2 target stores a 256-character source exactly, and refuses a
    257-character source with the length constraint, leaving no schedule behind.
    """
    evb = ctx.client("eventbridgev2")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")

    bus_name = ctx.unique_name("sim2real-xsvc-v2src-bus-")
    bus = evb.create_event_bus(Name=bus_name, Tags={"sim2real": bus_name})
    bus_arn = bus["EventBusArn"]
    ctx.on_cleanup(lambda arn=bus_arn: _delete_bus(evb, arn))
    _wait_bus_active(ctx, evb, bus_arn)

    role_name = ctx.unique_name("sim2real-xsvc-v2src-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": role_name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="publish-to-own-bus",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish-to-own-bus"),
        "NoSuchEntity",
    ))

    group = ctx.unique_name("sim2real-xsvc-v2src-grp-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": group}])
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule_group(Name=group),
                             "ResourceNotFoundException"))

    def _request(name: str, source: str) -> dict:
        return {
            "Name": name, "GroupName": group, "ScheduleExpression": "rate(14 days)",
            "State": "DISABLED", "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": bus_arn, "RoleArn": role_arn,
                       "EventBridgePutEventsV2Parameters": {
                           "DetailType": _DETAIL_TYPE, "Source": source}},
        }

    ok_name = ctx.unique_name("sim2real-xsvc-v2src-ok-")
    _create_with_iam_retry(sch, **_request(ok_name, _SOURCE_AT_LIMIT))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=ok_name, GroupName=group),
                             "ResourceNotFoundException"))

    stored = sch.get_schedule(Name=ok_name, GroupName=group)["Target"]
    params = stored.get("EventBridgePutEventsV2Parameters")
    assert params == {"DetailType": _DETAIL_TYPE, "Source": _SOURCE_AT_LIMIT}, (
        f"the stored v2 parameters were {params!r}, not the 256-character source sent"
    )
    assert stored.get("Arn") == bus_arn, f"the stored target was {stored.get('Arn')!r}"

    long_name = ctx.unique_name("sim2real-xsvc-v2src-long-")
    too_long = _SOURCE_AT_LIMIT + "q"
    code, msg = _error(lambda: sch.create_schedule(**_request(long_name, too_long)))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=long_name, GroupName=group),
                             "ResourceNotFoundException"))
    assert code == "ValidationException", f"a 257-character source was refused with {code!r}"
    expected = (
        f"1 validation error detected: Value '{too_long}' at "
        "'target.eventBridgePutEventsV2Parameters.source' failed to satisfy constraint: "
        "Member must have length less than or equal to 256"
    )
    assert msg == expected, f"the refusal said {msg!r}"

    code, msg = _error(lambda: sch.get_schedule(Name=long_name, GroupName=group))
    assert code == "ResourceNotFoundException", f"reading the refused schedule gave {code!r}"
    assert msg == f"Schedule {long_name} does not exist.", f"the not-found said {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
