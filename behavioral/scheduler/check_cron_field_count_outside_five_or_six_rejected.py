"""cron-field-count-outside-five-or-six-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-field-count-outside-five-or-six-rejected"
GROUP = "schedule-expression"
SERVICES = ["scheduler"]

_WITH_YEAR = "cron(15 9 ? * MON *)"
_WITHOUT_YEAR = "cron(15 9 ? * MON)"
_REFUSED = ("cron(15 9 ? * MON * *)", "cron(15 9 ? *)")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _send_role(ctx, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume that can send only to ``queue_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cronfc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _create_once_role_is_assumable(sched, **request):
    """CreateSchedule, retried with backoff only while the new role cannot yet be assumed."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sched.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Scheduler cron() takes five fields plus an optional sixth, Year: a cron with or without
    Year is stored as sent, while one with seven or four fields is refused and creates nothing.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-cronfc-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    target = {"Arn": queue_arn, "RoleArn": _send_role(ctx, queue_arn)}

    def request(name: str, expression: str) -> dict:
        return {"Name": name, "ScheduleExpression": expression, "State": "DISABLED",
                "FlexibleTimeWindow": {"Mode": "OFF"}, "Target": target}

    accepted = {}
    for label, expression in (("with-year", _WITH_YEAR), ("without-year", _WITHOUT_YEAR)):
        name = ctx.unique_name(f"sim2real-cronfc-{label}-")
        if not accepted:
            _create_once_role_is_assumable(sched, **request(name, expression))
        else:
            sched.create_schedule(**request(name, expression))
        ctx.on_cleanup(_teardown(lambda n=name: sched.delete_schedule(Name=n),
                                 "ResourceNotFoundException"))
        stored = sched.get_schedule(Name=name)["ScheduleExpression"]
        assert stored == expression, f"cron {expression!r} read back as {stored!r}"
        accepted[name] = expression

    for expression in _REFUSED:
        bad = ctx.unique_name("sim2real-cronfc-bad-")
        got = _refusal(lambda b=bad, e=expression: sched.create_schedule(**request(b, e)))
        ctx.on_cleanup(_teardown(lambda b=bad: sched.delete_schedule(Name=b),
                                 "ResourceNotFoundException"))
        want = ("ValidationException", f"Invalid Schedule Expression {expression}.")
        assert got == want, f"cron {expression!r} was answered {got!r}, expected {want!r}"
        absent = _refusal(lambda b=bad: sched.get_schedule(Name=b))
        want_absent = ("ResourceNotFoundException", f"Schedule {bad} does not exist.")
        assert absent == want_absent, (
            f"after refusing {expression!r}, GetSchedule answered {absent!r}, expected {want_absent!r}"
        )

    listed = set()
    for page in sched.get_paginator("list_schedules").paginate(NamePrefix="sim2real-cronfc-"):
        listed.update(s["Name"] for s in page["Schedules"])
    missing = sorted(set(accepted) - listed)
    assert not missing, f"{len(missing)} accepted schedule(s) are missing from ListSchedules"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
