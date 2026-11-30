"""list-schedules-summary-matches-get-schedule."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedules-summary-matches-get-schedule"
GROUP = "consistency"
SERVICES = ["scheduler"]

_SUMMARY_MEMBERS = ("Arn", "CreationDate", "GroupName", "LastModificationDate", "Name", "State")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes mean the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delivery_role(ctx, iam, queue_arn: str) -> str:
    """A role the scheduler service may assume, allowed only to send to ``queue_arn``."""
    role = ctx.unique_name("sim2real-sched-lst-")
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send"), "NoSuchEntity")
    )
    return arn


def _create_schedule(sch, **kwargs) -> None:
    """CreateSchedule, retried while a just-created role is not yet assumable by the service."""
    for attempt in range(8):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))


def _summaries(sch, group: str) -> dict[str, dict]:
    pages = sch.get_paginator("list_schedules").paginate(GroupName=group)
    return {s["Name"]: s for page in pages for s in page["Schedules"]}


def _expected_summary(got: dict) -> dict:
    summary = {m: got[m] for m in _SUMMARY_MEMBERS}
    summary["Target"] = {"Arn": got["Target"]["Arn"]}
    return summary


def _converged(sch, group: str, expected: dict[str, dict]) -> dict[str, dict]:
    """Poll ListSchedules until each expected schedule's item equals its expected summary."""
    for _ in range(20):
        listed = _summaries(sch, group)
        if all(listed.get(name) == want for name, want in expected.items()):
            return listed
        time.sleep(2)
    return listed


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each schedule in a group, the ListSchedules item equals GetSchedule on Arn, CreationDate,
    GroupName, LastModificationDate, Name, State and Target Arn, before and after an UpdateSchedule.
    """
    sch, iam, sqs = ctx.client("scheduler"), ctx.client("iam"), ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sched-lst-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    role_arn = _delivery_role(ctx, iam, queue_arn)

    group = ctx.unique_name("sim2real-grp-lst-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException")
    )

    # Neither schedule can fire while the check runs: one is DISABLED, the other is a single
    # occurrence thirty days ahead.
    far = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S")
    target = {"Arn": queue_arn, "RoleArn": role_arn, "Input": json.dumps({"check": CHECK})}
    specs = {
        ctx.unique_name("sim2real-sch-on-"): {"State": "ENABLED", "ScheduleExpression": f"at({far})"},
        ctx.unique_name("sim2real-sch-off-"): {"State": "DISABLED", "ScheduleExpression": "rate(1 day)"},
    }
    for name, spec in specs.items():
        _create_schedule(
            sch, Name=name, GroupName=group, Target=target,
            FlexibleTimeWindow={"Mode": "OFF"}, **spec,
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: sch.delete_schedule(Name=n, GroupName=group),
                "ResourceNotFoundException",
            )
        )

    expected = {n: _expected_summary(sch.get_schedule(Name=n, GroupName=group)) for n in specs}
    listed = _converged(sch, group, expected)
    for name, want in expected.items():
        assert listed.get(name) == want, (
            f"ListSchedules item {listed.get(name)!r} differs from GetSchedule's {want!r}"
        )
    assert {listed[n]["State"] for n in specs} == {"ENABLED", "DISABLED"}, (
        f"listed states are {sorted(listed[n]['State'] for n in specs)!r}"
    )

    # An update moves the schedule's state and modification date in both views alike.
    off_name = next(n for n, s in specs.items() if s["State"] == "DISABLED")
    sch.update_schedule(
        Name=off_name, GroupName=group, Target=target, FlexibleTimeWindow={"Mode": "OFF"},
        ScheduleExpression=f"at({far})", State="ENABLED", Description="updated",
    )
    updated = _expected_summary(sch.get_schedule(Name=off_name, GroupName=group))
    assert updated["LastModificationDate"] > expected[off_name]["LastModificationDate"], (
        f"UpdateSchedule left LastModificationDate at {updated['LastModificationDate']!r}"
    )
    assert updated["State"] == "ENABLED", f"UpdateSchedule left State at {updated['State']!r}"
    assert updated["CreationDate"] == expected[off_name]["CreationDate"], (
        f"UpdateSchedule moved CreationDate to {updated['CreationDate']!r}"
    )
    relisted = _converged(sch, group, {off_name: updated})
    assert relisted.get(off_name) == updated, (
        f"after UpdateSchedule the ListSchedules item is {relisted.get(off_name)!r}, "
        f"GetSchedule says {updated!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
