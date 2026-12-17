"""update-schedule-raw-events-metadata-key-with-slash-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-raw-events-metadata-key-with-slash-rejected"
GROUP = "target-parameters"
SERVICES = ["scheduler"]

_EXPRESSION = "rate(1 day)"
_KEPT = {"tenant": "blue"}
_SLASHED = {"team/blue": "east"}
_NEIGHBOUR = {"team-blue": "east"}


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _bus_arn(ctx, partition: str, name: str) -> str:
    """The event bus v2 ARN form for ``name`` in this account, with a suffix derived from it."""
    suffix = hashlib.sha256(name.encode()).hexdigest()[:25]
    return f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-busv2/{name}/{suffix}"


def _publisher_role(ctx) -> tuple[str, str]:
    """A scheduler execution role allowed PutRawEvents only; returns (arn, partition)."""
    iam = ctx.client("iam")
    rn = ctx.unique_name("sim2real-sched-raw-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=rn, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=rn), "NoSuchEntity"))
    shape = re.fullmatch(rf"arn:(aws[a-z-]*):iam::{ctx.account}:role/{re.escape(rn)}", arn)
    assert shape, f"role {rn!r} has ARN {arn!r}"
    return arn, shape.group(1)


def _grant(ctx, role_arn: str, bus_arn: str) -> None:
    iam = ctx.client("iam")
    rn = role_arn.rsplit("/", 1)[1]
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "events:PutRawEvents", "Resource": bus_arn}],
    }
    iam.put_role_policy(RoleName=rn, PolicyName="raw-events", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=rn, PolicyName="raw-events"), "NoSuchEntity")
    )


def _args(name: str, target: dict) -> dict:
    return {
        "Name": name,
        "ScheduleExpression": _EXPRESSION,
        "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": target,
    }


def _create(sch, kwargs: dict) -> str:
    """CreateSchedule, retried while the fresh role is not yet assumable; returns the ARN."""
    pause = 2.0
    for attempt in range(8):
        try:
            return sch.create_schedule(**kwargs)["ScheduleArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            if attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _metadata(sch, name: str):
    target = sch.get_schedule(Name=name)["Target"]
    return target.get("EventBridgePutRawEventsParameters", {}).get("Metadata")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateSchedule refuses an event bus v2 PutRawEvents target whose Metadata key contains "/"
    (ValidationException) and keeps the stored Metadata, while the same key with "-" in place of
    "/" is accepted and stored.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_EventBridgePutRawEventsParameters.html
    """
    sch = ctx.client("scheduler")
    role_arn, partition = _publisher_role(ctx)
    bus_arn = _bus_arn(ctx, partition, ctx.unique_name("sim2real-sched-raw-bus-"))
    _grant(ctx, role_arn, bus_arn)

    def target(metadata: dict) -> dict:
        return {
            "Arn": bus_arn,
            "RoleArn": role_arn,
            "Input": json.dumps({"origin": CHECK}),
            "EventBridgePutRawEventsParameters": {"Metadata": metadata},
        }

    name = ctx.unique_name("sim2real-sched-raw-")[:64]
    schedule_arn = _create(sch, _args(name, target(_KEPT)))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:{partition}:scheduler:{re.escape(ctx.region)}:{ctx.account}:schedule/default/{name}",
        schedule_arn,
    ), f"CreateSchedule returned ScheduleArn {schedule_arn!r}"
    assert _metadata(sch, name) == _KEPT, f"the created target stores {_metadata(sch, name)!r}"

    got = _refused(lambda: sch.update_schedule(**_args(name, target(_SLASHED))))
    (key, value), = _SLASHED.items()
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{{{key}={value}}}' at "
        "'target.eventBridgePutRawEventsParameters.metadata' failed to satisfy constraint: "
        "Map keys must satisfy constraint: [Member must have length less than or equal to 128, "
        "Member must have length greater than or equal to 1, "
        "Member must satisfy regular expression pattern: [^/]+]",
    ), f"a Metadata key with '/' was answered {got!r}"
    kept = _metadata(sch, name)
    assert kept == _KEPT, f"after the refused update the target stores Metadata {kept!r}"

    sch.update_schedule(**_args(name, target(_NEIGHBOUR)))
    stored = _metadata(sch, name)
    assert stored == _NEIGHBOUR, (
        f"after updating to the key {next(iter(_NEIGHBOUR))!r} the target stores {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
