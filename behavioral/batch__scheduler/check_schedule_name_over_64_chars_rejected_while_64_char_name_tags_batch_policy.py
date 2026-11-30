"""schedule-name-over-64-chars-rejected-while-64-char-name-tags-batch-policy."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-name-over-64-chars-rejected-while-64-char-name-tags-batch-policy"
GROUP = "naming"
SERVICES = ["batch", "scheduler"]

_TAG = {"sim2real": "schedule-name-rule"}
_UNIVERSAL_TAG_RESOURCE = "arn:aws:scheduler:::aws-sdk:batch:tagResource"
_LEAD_S = 40


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20))


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _invoker_role(ctx, policy_arn: str) -> str:
    """A role Scheduler assumes, allowed only batch:TagResource on the one scheduling policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-schedname-")[:64]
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
        Tags=[{"Key": "sim2real", "Value": "schedule-name-rule"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="tag-one-policy",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "batch:TagResource",
                           "Resource": policy_arn}],
        }),
    )
    return arn


def _at(offset_s: int) -> str:
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=offset_s)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


def _create_schedule(ctx, sch, name: str, group: str, target: dict) -> None:
    """CreateSchedule, retried while IAM has not yet let Scheduler assume the new role."""
    delay = 2.0
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name, GroupName=group, ScheduleExpression=_at(_LEAD_S),
                ScheduleExpressionTimezone="UTC", FlexibleTimeWindow={"Mode": "OFF"},
                Target=target, State="ENABLED",
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(
        lambda n=name, g=group: sch.delete_schedule(Name=n, GroupName=g),
        "ResourceNotFoundException",
    ))


def _batch_tags(batch, arn: str) -> dict:
    return batch.list_tags_for_resource(resourceArn=arn).get("tags", {})


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "concern:eventing",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A schedule name over 64 characters is refused, while a 64-character name of letters, digits,
    hyphens, underscores and periods is accepted, unique only within its group, and each such
    schedule fires and tags a Batch scheduling policy under its own schedule ARN.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/scheduler.html
    """
    sch = ctx.client("scheduler")
    batch = ctx.client("batch")

    policy_name = ctx.unique_name("sim2real-xsvc-schedname-pol-")[:128]
    policy_arn = batch.create_scheduling_policy(name=policy_name, tags=_TAG)["arn"]
    ctx.on_cleanup(_teardown(lambda: batch.delete_scheduling_policy(arn=policy_arn),
                             "ClientException"))
    role_arn = _invoker_role(ctx, policy_arn)

    groups = []
    for _ in range(2):
        g = ctx.unique_name("sim2real-xsvc-schedname-g-")[:64]
        sch.create_schedule_group(Name=g, Tags=[{"Key": "sim2real", "Value": "schedule-name-rule"}])
        ctx.on_cleanup(_teardown(lambda n=g: sch.delete_schedule_group(Name=n),
                                 "ResourceNotFoundException"))
        groups.append(g)

    stem = ctx.unique_name("s2r.Name_")
    legal = (stem + "-" + "x9_.Z" * 20)[:64]
    assert len(legal) == 64, f"the legal neighbour is {len(legal)} characters, expected 64"
    too_long = legal + "q"

    def target(key: str) -> dict:
        return {
            "Arn": _UNIVERSAL_TAG_RESOURCE,
            "RoleArn": role_arn,
            "Input": json.dumps({"ResourceArn": policy_arn,
                                 "Tags": {key: "<aws.scheduler.schedule-arn>"}}),
            "RetryPolicy": {"MaximumRetryAttempts": 3, "MaximumEventAgeInSeconds": 300},
        }

    # The legal neighbour is accepted in the first group.
    _create_schedule(ctx, sch, legal, groups[0], target("fired-a"))
    got = sch.get_schedule(Name=legal, GroupName=groups[0])
    assert got["Name"] == legal and got["GroupName"] == groups[0], (
        f"GetSchedule returned name {got.get('Name')!r} in group {got.get('GroupName')!r}"
    )

    # One character more is refused with the length constraint, and nothing is created.
    code, msg = _error(lambda: sch.create_schedule(
        Name=too_long, GroupName=groups[0], ScheduleExpression=_at(_LEAD_S),
        FlexibleTimeWindow={"Mode": "OFF"}, Target=target("never"), State="ENABLED",
    ))
    # The rejected name sits between the fixed prefix and the constraint text.
    assert code == "ValidationException" and msg.startswith(
        "1 validation error detected: Value '"
    ) and msg.endswith(
        "' at 'name' failed to satisfy constraint: Member must have length less than or equal to 64"
    ), f"a 65-character name gave {(code, msg)!r}"

    # The same 64-character name again in the same group conflicts.
    code, msg = _error(lambda: sch.create_schedule(
        Name=legal, GroupName=groups[0], ScheduleExpression=_at(_LEAD_S),
        FlexibleTimeWindow={"Mode": "OFF"}, Target=target("never"), State="ENABLED",
    ))
    assert code == "ConflictException" and msg.startswith("Schedule ") and msg.endswith(
        " already exists."
    ), f"a duplicate name in one group gave {(code, msg)!r}"

    listed = {
        s["Name"]
        for page in sch.get_paginator("list_schedules").paginate(
            GroupName=groups[0], NamePrefix=stem)
        for s in page["Schedules"]
    }
    assert listed == {legal}, f"group {groups[0]!r} lists {sorted(listed)!r}, expected only the legal name"

    # The same name in a second group is a distinct schedule.
    _create_schedule(ctx, sch, legal, groups[1], target("fired-b"))

    expected = {
        "fired-a": f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/{groups[0]}/{legal}",
        "fired-b": f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/{groups[1]}/{legal}",
    }
    deadline = time.monotonic() + _wait_s(ctx, 240.0)
    while True:
        seen = _batch_tags(batch, policy_arn)
        if all(k in seen for k in expected):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the policy carries tags {seen!r}; both schedules never fired")
        time.sleep(2)
    fired = {k: seen[k] for k in expected}
    assert fired == expected, f"the schedules tagged the policy with {fired!r}, expected {expected!r}"
    assert "never" not in seen, f"a refused schedule fired anyway: tags {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
