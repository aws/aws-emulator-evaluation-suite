"""update-schedule-put-events-v2-source-with-aws-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-put-events-v2-source-with-aws-prefix-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_SOURCE_PATTERN = r"(?=[/\.\-_A-Za-z0-9]+)((?!aws\.).*)|(\$(\.[\w_-]+(\[(\d+|\*)\])*)*)"
_BUS_ACTIVE_BUDGET_S = 120.0
_BUS_DELETE_BUDGET_S = 40.0
_ROLE_ATTEMPTS = 10


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_bus(ctx, ebv2, bus_arn: str):
    """Delete the bus once it has left a transitional state, waiting until it is gone."""

    def run_undo() -> None:
        deadline = time.monotonic() + min(_BUS_DELETE_BUDGET_S, ctx.time_left() or _BUS_DELETE_BUDGET_S)
        while True:
            try:
                ebv2.delete_event_bus(EventBusArn=bus_arn)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "InvalidStateException" or time.monotonic() > deadline:
                    raise
                time.sleep(2)
        while time.monotonic() < deadline:
            try:
                ebv2.describe_event_bus(EventBusArn=bus_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("the event bus was still listed after its delete")

    return run_undo


def _make_bus(ctx, ebv2) -> str:
    name = ctx.unique_name("sim2real-sched-v2bus-")
    bus_arn = ebv2.create_event_bus(Name=name, Tags={"sim2real": CHECK})["EventBusArn"]
    ctx.on_cleanup(_delete_bus(ctx, ebv2, bus_arn))
    deadline = time.monotonic() + _BUS_ACTIVE_BUDGET_S
    while True:
        state = ebv2.describe_event_bus(EventBusArn=bus_arn)["State"]
        if state == "ACTIVE":
            return bus_arn
        if time.monotonic() > deadline:
            raise AssertionError(f"the event bus stayed {state!r} instead of becoming ACTIVE")
        time.sleep(2)


def _make_role(ctx, iam, bus_arn: str) -> str:
    name = ctx.unique_name("sim2real-sched-v2role-")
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="put-events", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-events"), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(sch, **kwargs) -> None:
    """CreateSchedule, retried while the new role is not yet assumable (IAM propagation)."""
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _ROLE_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 8))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule refuses an event bus v2 PutEvents target whose Source starts with 'aws.' and
    keeps the stored Source, while 'aws.' later in the Source is accepted and stored.
    """
    sch = ctx.client("scheduler")
    ebv2 = ctx.client("eventbridgev2")
    iam = ctx.client("iam")

    bus_arn = _make_bus(ctx, ebv2)
    role_arn = _make_role(ctx, iam, bus_arn)

    group = ctx.unique_name("sim2real-sched-v2grp-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-sched-v2src-")

    def request(source: str) -> dict:
        # DISABLED on every write: an update resets an omitted State to ENABLED.
        return {
            "Name": name, "GroupName": group, "ScheduleExpression": "rate(1 day)",
            "FlexibleTimeWindow": {"Mode": "OFF"}, "State": "DISABLED",
            "Target": {
                "Arn": bus_arn, "RoleArn": role_arn, "Input": json.dumps({"order": 1}),
                "EventBridgePutEventsV2Parameters": {"DetailType": "OrderPlaced", "Source": source},
            },
        }

    _create_when_role_assumable(sch, **request("orders.service"))
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=name, GroupName=group), "ResourceNotFoundException"))

    stored = sch.get_schedule(Name=name, GroupName=group)["Target"]
    assert stored["EventBridgePutEventsV2Parameters"]["Source"] == "orders.service", (
        f"the created schedule stored {stored.get('EventBridgePutEventsV2Parameters')!r}"
    )

    refused = _refusal(lambda: sch.update_schedule(**request("aws.orders")))
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'aws.orders' at "
        "'target.eventBridgePutEventsV2Parameters.source' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_SOURCE_PATTERN}",
    )
    assert refused == expected, f"an 'aws.'-prefixed Source was refused as {refused!r}, expected {expected!r}"

    after = sch.get_schedule(Name=name, GroupName=group)["Target"]["EventBridgePutEventsV2Parameters"]
    assert after == {"DetailType": "OrderPlaced", "Source": "orders.service"}, (
        f"the refused update changed the stored target parameters to {after!r}"
    )

    sch.update_schedule(**request("orders.aws.v2"))
    neighbour = sch.get_schedule(Name=name, GroupName=group)
    params = neighbour["Target"]["EventBridgePutEventsV2Parameters"]
    assert params == {"DetailType": "OrderPlaced", "Source": "orders.aws.v2"}, (
        f"a Source with 'aws.' after its first character was stored as {params!r}"
    )
    assert neighbour["State"] == "DISABLED", f"the updated schedule is {neighbour['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
