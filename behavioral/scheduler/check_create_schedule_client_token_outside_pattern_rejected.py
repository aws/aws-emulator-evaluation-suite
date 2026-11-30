"""create-schedule-client-token-outside-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-client-token-outside-pattern-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]

_TRUST_PENDING = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."


def _undo(fn, *missing):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return run_undo


def _queue_target(ctx):
    """An own queue plus an own role Scheduler may assume to send to it, as a schedule Target."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-cltok-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role_name = ctx.unique_name("sim2real-behav-cltok-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="send-to-own-queue",
                        PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="send-to-own-queue"), "NoSuchEntity"))
    return {"Arn": queue_arn, "RoleArn": role_arn}


def _once_trusted(call):
    """Run ``call``, retrying with backoff only while the new role's trust is still propagating."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _TRUST_PENDING or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _refusal(call, on_success):
    """The (code, message) ``call`` is refused with; a success is cleaned up and then fails."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    on_success()
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _missing(sch, name):
    """The (code, message) GetSchedule answers for ``name``; raises if the schedule exists."""
    return _refusal(lambda: sch.get_schedule(Name=name), lambda: None)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule refuses a ClientToken holding a character outside letters, digits, '-' and
    '_' with the pattern constraint message and creates nothing, while a token built only from
    those characters creates the schedule.
    """
    sch = ctx.client("scheduler", config=Config(parameter_validation=False))
    target = _queue_target(ctx)
    common = {"ScheduleExpression": "rate(7 days)", "FlexibleTimeWindow": {"Mode": "OFF"},
              "State": "DISABLED", "Target": target}

    accepted = ctx.unique_name("sim2real-behav-cltok-ok-")
    _once_trusted(lambda: sch.create_schedule(
        Name=accepted, ClientToken="Ab9-tok_EN-42", Description="legal token", **common))
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=accepted), "ResourceNotFoundException"))
    got = sch.get_schedule(Name=accepted)
    assert got["Name"] == accepted and got.get("Description") == "legal token", (
        f"the schedule created with a legal token read back as {got.get('Name')!r} / "
        f"{got.get('Description')!r}"
    )

    for token in ("tok.en", "tok en"):
        refused = ctx.unique_name("sim2real-behav-cltok-bad-")
        got_err = _refusal(
            lambda n=refused, t=token: sch.create_schedule(Name=n, ClientToken=t, **common),
            lambda n=refused: ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=n),
                                                   "ResourceNotFoundException")),
        )
        want = ("ValidationException",
                f"1 validation error detected: Value '{token}' at 'clientToken' failed to "
                "satisfy constraint: Member must satisfy regular expression pattern: "
                "[a-zA-Z0-9-_]+")
        assert got_err == want, f"ClientToken {token!r}: expected {want!r}, got {got_err!r}"
        gone = _missing(sch, refused)
        assert gone == ("ResourceNotFoundException", f"Schedule {refused} does not exist."), (
            f"after the refused create, GetSchedule of its name answered {gone!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
