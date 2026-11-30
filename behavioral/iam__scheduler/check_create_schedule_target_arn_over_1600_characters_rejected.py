"""create-schedule-target-arn-over-1600-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-target-arn-over-1600-characters-rejected"
GROUP = "validation"
SERVICES = ["iam", "scheduler"]

_ARN_LIMIT = 1600


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _assumable_role(ctx, iam) -> str:
    """A role whose trust policy lets EventBridge Scheduler in this account assume it."""
    role = ctx.unique_name("sim2real-behav-tlen-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn


def _create_once_role_visible(sch, **request):
    """CreateSchedule, retried with backoff only while the new role has not yet propagated."""
    for attempt in range(10):
        try:
            return sch.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "execution role" not in err["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))


def _drop_schedule(sch, name: str) -> None:
    """Delete the schedule and poll until GetSchedule no longer finds it."""
    sch.delete_schedule(Name=name)
    for attempt in range(10):
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"schedule {name!r} was still readable after its delete")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _queue_arn_of_length(ctx, stem: str, length: int) -> str:
    head = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{stem}-"
    return head + "q" * (length - len(head))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule stores a Target.Arn of exactly 1600 characters unchanged and refuses one of
    1601 characters on length alone, creating no schedule for it.
    """
    sch, iam = ctx.client("scheduler"), ctx.client("iam")
    role_arn = _assumable_role(ctx, iam)
    at_limit_name = ctx.unique_name("sim2real-behav-tlen-")
    over_name = ctx.unique_name("sim2real-behav-tlen-")
    at_limit = _queue_arn_of_length(ctx, at_limit_name, _ARN_LIMIT)
    over = _queue_arn_of_length(ctx, over_name, _ARN_LIMIT + 1)
    assert (len(at_limit), len(over)) == (_ARN_LIMIT, _ARN_LIMIT + 1), "target ARNs built wrong"

    def request(name: str, target_arn: str) -> dict:
        # DISABLED: the schedule never invokes its target.
        return {
            "Name": name,
            "ScheduleExpression": "rate(1 day)",
            "State": "DISABLED",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": target_arn, "RoleArn": role_arn, "Input": "{}"},
        }

    _create_once_role_visible(sch, **request(at_limit_name, at_limit))
    ctx.on_cleanup(_swallow_missing(lambda n=at_limit_name: _drop_schedule(sch, n),
                                    "ResourceNotFoundException"))
    stored = sch.get_schedule(Name=at_limit_name)["Target"]["Arn"]
    assert stored == at_limit, (
        f"GetSchedule returned a Target.Arn of {len(stored)} characters that differs from the "
        f"{_ARN_LIMIT}-character ARN sent"
    )

    # Registered first so a wrongly accepted create is still removed.
    ctx.on_cleanup(_swallow_missing(lambda n=over_name: _drop_schedule(sch, n),
                                    "ResourceNotFoundException"))
    code, message = _refusal(lambda: sch.create_schedule(**request(over_name, over)))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'target.arn' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ARN_LIMIT}",
    )
    assert (code, message) == expected, (
        f"a {_ARN_LIMIT + 1}-character Target.Arn was refused with {code!r}: {message[-200:]!r}"
    )

    code, message = _refusal(lambda: sch.get_schedule(Name=over_name))
    assert (code, message) == ("ResourceNotFoundException", f"Schedule {over_name} does not exist."), (
        f"GetSchedule for the refused schedule answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
