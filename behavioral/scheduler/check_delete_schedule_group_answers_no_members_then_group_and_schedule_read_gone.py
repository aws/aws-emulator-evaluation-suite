"""delete-schedule-group-answers-no-members-then-group-and-schedule-read-gone."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schedule-group-answers-no-members-then-group-and-schedule-read-gone"
GROUP = "lifecycle"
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


def _group_gone(sch, group: str, budget_s: float = 120.0) -> None:
    """Poll GetScheduleGroup until the group reads not-found; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = sch.get_schedule_group(Name=group).get("State")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"group {group} still reads {last!r} after {budget_s}s")
        time.sleep(2)


def _delete_group(sch, group: str) -> None:
    sch.delete_schedule_group(Name=group)
    _group_gone(sch, group)


def _delete_queue(sqs, url: str) -> None:
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
            "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"
        ):
            raise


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


def _listed_groups(sch, prefix: str) -> set[str]:
    pages = sch.get_paginator("list_schedule_groups").paginate(NamePrefix=prefix)
    return {g["Name"] for page in pages for g in page["ScheduleGroups"]}


def _listing_without(sch, group: str, budget_s: float = 60.0) -> set[str]:
    """ListScheduleGroups under the group's prefix, polled until the group drops out or time ends."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _listed_groups(sch, group)
        if group not in listed or time.monotonic() > deadline:
            return listed
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteScheduleGroup answers 200 carrying no output members, and the group and the schedule
    it held then read not-found, drop out of listings, and refuse a second delete.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_DeleteScheduleGroup.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    group = ctx.unique_name("sim2real-delgrp-")
    queue_url = sqs.create_queue(QueueName=group, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _delete_queue(sqs, queue_url))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-delgrp-role-")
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
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send"), "NoSuchEntity"
    ))

    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_group(sch, group), "ResourceNotFoundException"))

    member = ctx.unique_name("sim2real-delgrp-member-")
    _create_accepted(sch, {
        "Name": member,
        "GroupName": group,
        "ScheduleExpression": "rate(1 day)",
        "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "held"},
    })
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=member, GroupName=group), "ResourceNotFoundException"
    ))
    held = sch.get_schedule(Name=member, GroupName=group)
    assert held["GroupName"] == group, f"member schedule reads group {held['GroupName']!r}, expected {group!r}"

    wire: dict = {}

    def capture(http_response, **_kwargs) -> None:
        wire["status"] = http_response.status_code
        wire["body"] = http_response.content

    sch.meta.events.register("after-call.scheduler.DeleteScheduleGroup", capture)
    answer = sch.delete_schedule_group(Name=group)
    sch.meta.events.unregister("after-call.scheduler.DeleteScheduleGroup", capture)

    assert wire.get("status") == 200, f"DeleteScheduleGroup answered HTTP {wire.get('status')!r}, expected 200"
    body = wire.get("body") or b""
    decoded = json.loads(body) if body.strip() else {}
    assert decoded == {}, f"DeleteScheduleGroup body carried members: {body[:300]!r}"
    assert set(answer) == {"ResponseMetadata"}, f"parsed answer has output members: {sorted(answer)!r}"

    _group_gone(sch, group)
    gone = f"Schedule group {group} does not exist."
    got = _refusal(lambda: sch.get_schedule_group(Name=group))
    assert got == ("ResourceNotFoundException", gone), f"GetScheduleGroup after delete: {got!r}"
    member_read = _refusal(lambda: sch.get_schedule(Name=member, GroupName=group))
    assert member_read == ("ResourceNotFoundException", gone), (
        f"the member schedule must go with its group; GetSchedule answered {member_read!r}"
    )
    listed = _listing_without(sch, group)
    assert group not in listed, f"deleted group still listed under its own prefix: {sorted(listed)!r}"
    again = _refusal(lambda: sch.delete_schedule_group(Name=group))
    assert again == ("ResourceNotFoundException", gone), f"second DeleteScheduleGroup: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
