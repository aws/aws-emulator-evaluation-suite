"""create-schedule-client-token-outside-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-client-token-outside-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_TAG = {"sim2real": "token-length-bounds"}
_AT_LIMIT = "tok-" + "7" * 60  # exactly 64 characters
_PAST_LIMIT = _AT_LIMIT + "q"  # 65 characters


def _teardown(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn):
    """The ``(code, message)`` pair ``fn`` is refused with; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a successful answer: {answer!r}")


def _queue_and_role(ctx):
    """An own queue and a role Scheduler may assume that may only send to it."""
    sqs, iam = ctx.client("sqs"), ctx.client("iam")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-ctk-q-"), tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-ctk-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    send = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="queue-send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="queue-send"),
                             "NoSuchEntity"))
    return {"Arn": arn, "RoleArn": role_arn}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule takes a ClientToken of 1..64 characters: a 64-character token creates the
    schedule, while a 65-character and an empty token are refused and create nothing."""
    sch = ctx.client("scheduler")
    # The empty token is below the model minimum, so it is sent past the SDK's local checks.
    unchecked = ctx.client("scheduler", config=Config(parameter_validation=False))
    target = _queue_and_role(ctx)

    def body(name, token):
        return {"Name": name, "ClientToken": token, "ScheduleExpression": "rate(7 days)",
                "FlexibleTimeWindow": {"Mode": "OFF"}, "State": "DISABLED", "Target": target}

    accepted = ctx.unique_name("sim2real-ctk-ok-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=accepted), "ResourceNotFoundException"))
    for attempt in range(10):
        # A just-created role is refused until IAM has propagated it.
        try:
            created = sch.create_schedule(**body(accepted, _AT_LIMIT))
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    assert created["ScheduleArn"].endswith(f":schedule/default/{accepted}"), (
        f"the 64-character-token schedule's ARN ends {created['ScheduleArn'][-80:]!r}"
    )

    long_name = ctx.unique_name("sim2real-ctk-long-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=long_name), "ResourceNotFoundException"))
    got = _refused(lambda: sch.create_schedule(**body(long_name, _PAST_LIMIT)))
    want = ("ValidationException",
            f"1 validation error detected: Value '{_PAST_LIMIT}' at 'clientToken' failed to satisfy "
            "constraint: Member must have length less than or equal to 64")
    assert got == want, f"a 65-character ClientToken was answered {got!r}, expected {want!r}"

    empty_name = ctx.unique_name("sim2real-ctk-empty-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=empty_name), "ResourceNotFoundException"))
    got = _refused(lambda: unchecked.create_schedule(**body(empty_name, "")))
    want = ("ValidationException",
            # The empty value breaks the token's character pattern as well as its minimum length.
            "2 validation errors detected: Value '' at 'clientToken' failed to satisfy "
            "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9-_]+; "
            "Value '' at 'clientToken' failed to satisfy "
            "constraint: Member must have length greater than or equal to 1")
    assert got == want, f"an empty ClientToken was answered {got!r}, expected {want!r}"

    for name in (long_name, empty_name):
        got = _refused(lambda n=name: sch.get_schedule(Name=n))
        want = ("ResourceNotFoundException", f"Schedule {name} does not exist.")
        assert got == want, f"the refused schedule read back as {got!r}, expected {want!r}"

    live = sch.get_schedule(Name=accepted)
    assert (live["Name"], live["State"], live["Target"]["Arn"]) == (accepted, "DISABLED", target["Arn"]), (
        f"the 64-character-token schedule reads back as {live['Name']!r}, {live['State']!r}, "
        f"targeting a queue that {'is' if live['Target']['Arn'] == target['Arn'] else 'is not'} its own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
