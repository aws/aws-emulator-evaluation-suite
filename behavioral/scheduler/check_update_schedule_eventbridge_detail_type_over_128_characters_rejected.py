"""update-schedule-eventbridge-detail-type-over-128-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-eventbridge-detail-type-over-128-characters-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_SOURCE = "sim2real.detail.length"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) that ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _execution_role(ctx, iam, name: str, bus_arn: str) -> str:
    """A role the scheduler may assume that may put events on the given bus."""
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected shape: {arn!r}"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="put-events",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-events"), "NoSuchEntity"
    ))
    return arn


def _target(bus_arn: str, role_arn: str, detail_type: str) -> dict:
    return {
        "Arn": bus_arn,
        "RoleArn": role_arn,
        "EventBridgeParameters": {"DetailType": detail_type, "Source": _SOURCE},
    }


def _create_when_role_assumable(sch, **kwargs) -> dict:
    """CreateSchedule, retried while a just-created execution role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sch.create_schedule(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateSchedule stores an EventBridge target DetailType of exactly 128 characters and refuses
    129 with ValidationException, leaving the stored 128-character DetailType in place.
    """
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dtlen-")
    role_name = ctx.unique_name("sim2real-dtlen-role-")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bus_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-bus/default"
    role_arn = _execution_role(ctx, iam, role_name, bus_arn)

    common = {
        "Name": name,
        "ScheduleExpression": "rate(1 day)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "State": "DISABLED",
    }
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    created = _create_when_role_assumable(sch, Target=_target(bus_arn, role_arn, "initial"), **common)
    schedule_arn = created["ScheduleArn"]
    assert re.fullmatch(
        rf"arn:{partition}:scheduler:{re.escape(ctx.region)}:{ctx.account}:schedule/default/"
        rf"{re.escape(name)}",
        schedule_arn,
    ), f"schedule ARN has an unexpected shape: {schedule_arn!r}"

    at_limit = "D" * 128
    sch.update_schedule(Target=_target(bus_arn, role_arn, at_limit), **common)
    stored = sch.get_schedule(Name=name)["Target"]["EventBridgeParameters"]
    assert stored == {"DetailType": at_limit, "Source": _SOURCE}, (
        f"after updating to a 128-character DetailType GetSchedule shows {stored!r}"
    )

    over_limit = "E" * 129
    code, message = _refusal(
        lambda: sch.update_schedule(Target=_target(bus_arn, role_arn, over_limit), **common)
    )
    expected = (
        f"1 validation error detected: Value '{over_limit}' at "
        "'target.eventBridgeParameters.detailType' failed to satisfy constraint: "
        "Member must have length less than or equal to 128"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 129-character DetailType was answered {code!r} {message!r}"
    )

    after = sch.get_schedule(Name=name)
    kept = after["Target"]["EventBridgeParameters"]
    assert kept == {"DetailType": at_limit, "Source": _SOURCE}, (
        f"the refused update changed the stored EventBridge parameters to {kept!r}"
    )
    assert after["Target"]["Arn"] == bus_arn and after["State"] == "DISABLED", (
        f"the refused update changed the target or state: {after['Target']['Arn']!r} "
        f"{after['State']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
