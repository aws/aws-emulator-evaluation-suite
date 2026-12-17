"""cron-with-seconds-field-rejected-while-every-minute-cron-fires-on-whole-minutes."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-with-seconds-field-rejected-while-every-minute-cron-fires-on-whole-minutes"
GROUP = "validation"
SERVICES = ["scheduler"]

_SUB_MINUTE_CRON = "cron(0/30 * * * * ? *)"
_EVERY_MINUTE_CRON = "cron(* * * * ? *)"
_OCCURRENCES = 2
_DELIVERY_BUDGET_S = 210.0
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


def _make_queue(ctx, sqs) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sched-minq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _make_role(ctx, iam, queue_arn: str) -> str:
    name = ctx.unique_name("sim2real-sched-minrole-")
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
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"), "NoSuchEntity"))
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


def _scheduled_times(ctx, sqs, url: str, want: int) -> list[datetime.datetime]:
    """Distinct scheduled-time stamps the queue receives, until ``want`` of them arrived."""
    budget = min(_DELIVERY_BUDGET_S, (ctx.time_left() or _DELIVERY_BUDGET_S) - 45)
    deadline = time.monotonic() + budget
    seen: set[datetime.datetime] = set()
    while len(seen) < want:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {len(seen)} distinct occurrence(s) of {_EVERY_MINUTE_CRON} arrived in "
                f"{budget:.0f}s: {sorted(t.isoformat() for t in seen)!r}"
            )
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in got.get("Messages", []):
            stamp = json.loads(msg["Body"])["at"]
            seen.add(datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return sorted(seen)


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A cron expression with a seconds field, which would fire faster than once a minute, is
    refused and creates nothing; the every-minute cron fires on whole minutes, 60 s apart.
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    url, queue_arn = _make_queue(ctx, sqs)
    role_arn = _make_role(ctx, iam, queue_arn)

    group = ctx.unique_name("sim2real-sched-mingrp-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-sched-min-")

    def request(expression: str) -> dict:
        return {
            "Name": name, "GroupName": group, "ScheduleExpression": expression,
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": queue_arn, "RoleArn": role_arn,
                "Input": json.dumps({"at": "<aws.scheduler.scheduled-time>"}),
            },
        }

    refused = _refusal(lambda: sch.create_schedule(**request(_SUB_MINUTE_CRON)))
    expected = ("ValidationException", f"Invalid Schedule Expression {_SUB_MINUTE_CRON}.")
    assert refused == expected, f"the seconds-field cron was refused as {refused!r}, expected {expected!r}"

    missing = _refusal(lambda: sch.get_schedule(Name=name, GroupName=group))
    assert missing == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
        f"after the refused create, GetSchedule answered {missing!r}"
    )

    _create_when_role_assumable(sch, **request(_EVERY_MINUTE_CRON))
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=name, GroupName=group), "ResourceNotFoundException"))
    stored = sch.get_schedule(Name=name, GroupName=group)["ScheduleExpression"]
    assert stored == _EVERY_MINUTE_CRON, f"the every-minute schedule stored {stored!r}"

    times = _scheduled_times(ctx, sqs, url, _OCCURRENCES)
    off_minute = [t.isoformat() for t in times if t.second or t.microsecond]
    assert not off_minute, f"occurrences not on a whole minute: {off_minute!r}"
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    assert gaps and all(g == 60 for g in gaps), (
        f"occurrences {[t.isoformat() for t in times]!r} are {gaps!r} s apart; an every-minute "
        f"cron fires once on each consecutive minute, 60 s apart"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
