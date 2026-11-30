"""update-schedule-description-over-max-length-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-description-over-max-length-rejected"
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
        QueueName=ctx.unique_name("sim2real-behav-updesc-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role_name = ctx.unique_name("sim2real-behav-updesc-role-")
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule stores a Description of exactly 512 characters and an empty one, and refuses
    513 characters with the length constraint message while the stored Description stays as it was.
    """
    sch = ctx.client("scheduler", config=Config(parameter_validation=False))
    target = _queue_target(ctx)
    name = ctx.unique_name("sim2real-behav-updesc-sched-")
    common = {"Name": name, "ScheduleExpression": "rate(7 days)",
              "FlexibleTimeWindow": {"Mode": "OFF"}, "State": "DISABLED", "Target": target}

    _once_trusted(lambda: sch.create_schedule(Description="seed", **common))
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))

    at_limit = "0123456789abcdef" * 32
    assert len(at_limit) == 512, f"the at-limit Description has length {len(at_limit)}"
    sch.update_schedule(Description=at_limit, **common)
    stored = sch.get_schedule(Name=name).get("Description")
    assert stored == at_limit, (
        f"a 512-character Description read back with length {len(stored or '')}"
    )

    over = at_limit + "Z"
    got = _refusal(lambda: sch.update_schedule(Description=over, **common), lambda: None)
    want = ("ValidationException",
            f"1 validation error detected: Value '{over}' at 'description' failed to satisfy "
            "constraint: Member must have length less than or equal to 512")
    assert got == want, f"513-character Description: expected {want!r}, got {got!r}"
    kept = sch.get_schedule(Name=name).get("Description")
    assert kept == at_limit, (
        f"after the refused update the Description has length {len(kept or '')}, expected 512"
    )

    sch.update_schedule(Description="", **common)
    cleared = sch.get_schedule(Name=name)
    assert cleared.get("Description", None) == "", (
        f"an empty Description read back as {cleared.get('Description', None)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
