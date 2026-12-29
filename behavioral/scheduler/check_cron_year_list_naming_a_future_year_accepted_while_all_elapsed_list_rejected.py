"""cron-year-list-naming-a-future-year-accepted-while-all-elapsed-list-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-year-list-naming-a-future-year-accepted-while-all-elapsed-list-rejected"
GROUP = "expression-grammar"
SERVICES = ["scheduler"]

_ROLE_WAIT_S = 180


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_s(ctx, cap_s):
    left = ctx.time_left()
    return max(5.0, min(cap_s, (cap_s if left is None else left) - 20.0))


def _create_when_role_usable(ctx, scheduler, **request):
    """CreateSchedule, retried while the just-created execution role cannot yet be assumed."""
    deadline = time.monotonic() + _wait_s(ctx, _ROLE_WAIT_S)
    pause = 2.0
    for _ in range(10):
        try:
            return scheduler.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume the role" not in err.get("Message", ""):
                raise
            if time.monotonic() + pause > deadline:
                raise AssertionError(f"execution role still not assumable: {err.get('Message')!r}") from exc
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    raise AssertionError("execution role still not assumable after 10 attempts")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cron() Year field given as a comma list is accepted while one listed year is still ahead,
    even beside an elapsed one; a list naming only elapsed years is refused as never firing.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")

    queue_name = ctx.unique_name("sim2real-ylist-q-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert queue_url.endswith(f"/{queue_name}"), f"QueueUrl {queue_url!r} does not end with the queue name"
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}", queue_arn
    ), f"unexpected QueueArn {queue_arn!r}"

    role_name = ctx.unique_name("sim2real-ylist-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"unexpected Role.Arn {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role_name, PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="send-to-own-queue"),
        "NoSuchEntity"))

    now = datetime.datetime.now(datetime.timezone.utc)
    year = now.year
    target = {"Arn": queue_arn, "RoleArn": role_arn}

    # A list mixing an elapsed year with two future ones: New Year's noon of next year is ahead.
    mixed_name = ctx.unique_name("sim2real-ylist-mixed-")
    mixed_expr = f"cron(0 12 1 1 ? {year - 2},{year + 1},{year + 3})"
    ctx.on_cleanup(_teardown(lambda n=mixed_name: scheduler.delete_schedule(Name=n),
                             "ResourceNotFoundException"))
    _create_when_role_usable(ctx, scheduler, Name=mixed_name, ScheduleExpression=mixed_expr,
                             FlexibleTimeWindow={"Mode": "OFF"}, Target=target)
    got = scheduler.get_schedule(Name=mixed_name)
    assert got["ScheduleExpression"] == mixed_expr, (
        f"expected ScheduleExpression {mixed_expr!r}, got {got['ScheduleExpression']!r}"
    )
    assert got["State"] == "ENABLED", f"expected State 'ENABLED', got {got['State']!r}"

    # Every listed year has already passed, so no invocation can ever be scheduled.
    # A whole-minute StartDate makes the refusal's echo of it known: Java's ISO local form.
    start = (now + datetime.timedelta(days=1)).replace(second=0, microsecond=0)
    elapsed_name = ctx.unique_name("sim2real-ylist-elapsed-")
    elapsed_expr = f"cron(0 12 1 1 ? {year - 5},{year - 3})"
    ctx.on_cleanup(_teardown(lambda n=elapsed_name: scheduler.delete_schedule(Name=n),
                             "ResourceNotFoundException"))
    got_refusal = _refusal(lambda: scheduler.create_schedule(
        Name=elapsed_name, ScheduleExpression=elapsed_expr, StartDate=start,
        FlexibleTimeWindow={"Mode": "OFF"}, Target=target))
    want = (
        "ValidationException",
        f"The schedule expression {elapsed_expr}, with StartDate {start:%Y-%m-%dT%H:%M} "
        "and EndDate null, is invalid because it will never schedule an invocation.",
    )
    assert got_refusal == want, f"expected {want!r}, got {got_refusal!r}"

    absent = _refusal(lambda: scheduler.get_schedule(Name=elapsed_name))
    assert absent == ("ResourceNotFoundException", f"Schedule {elapsed_name} does not exist."), (
        f"the refused create must leave no schedule behind, got {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
