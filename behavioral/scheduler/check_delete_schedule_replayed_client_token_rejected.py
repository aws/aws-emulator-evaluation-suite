"""delete-schedule-replayed-client-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schedule-replayed-client-token-rejected"
GROUP = "idempotency"
SERVICES = ["scheduler"]

_NEVER_REACHED = "at(2036-02-10T17:45:00)"
_ROLE_RETRY_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on ``not_found`` codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _queue_and_sender_role(ctx):
    """A queue and a Scheduler-assumable role whose only permission is sending to it."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-del-tok-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-del-tok-role-")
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
    iam.put_role_policy(
        RoleName=role, PolicyName="queue-send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                           "Resource": queue_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="queue-send"), "NoSuchEntity"
    ))
    return queue_arn, role_arn


def _create(scheduler, params):
    """CreateSchedule, with a bounded backoff only while the fresh role cannot yet be assumed."""
    delay = 1.0
    for attempt in range(_ROLE_RETRY_ATTEMPTS):
        try:
            return scheduler.create_schedule(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            # IAM propagation: the role exists but Scheduler cannot assume it yet.
            if (err["Code"] != "ValidationException" or "assume the role" not in err["Message"]
                    or attempt == _ROLE_RETRY_ATTEMPTS - 1):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteSchedule replayed with the same ClientToken is refused as not found rather than
    answered idempotently, and the same token later deletes a schedule re-created under the name.
    """
    scheduler = ctx.client("scheduler")
    queue_arn, role_arn = _queue_and_sender_role(ctx)
    name = ctx.unique_name("sim2real-del-tok-")
    # DISABLED with a one-time occurrence years away: the schedule never fires.
    params = {
        "Name": name,
        "ScheduleExpression": _NEVER_REACHED,
        "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn},
    }
    _create(scheduler, params)
    ctx.on_cleanup(_teardown(lambda: scheduler.delete_schedule(Name=name),
                             "ResourceNotFoundException"))
    missing = ("ResourceNotFoundException", f"Schedule {name} does not exist.")

    # Positive control: the first delete with the token succeeds and the schedule is gone.
    scheduler.delete_schedule(Name=name, ClientToken="delete-token-1")
    gone = _refusal(lambda: scheduler.get_schedule(Name=name))
    assert gone == missing, f"GetSchedule after the delete answered {gone!r}, expected {missing!r}"

    replayed = _refusal(lambda: scheduler.delete_schedule(Name=name, ClientToken="delete-token-1"))
    assert replayed == missing, (
        f"the replayed delete answered {replayed!r}, expected {missing!r}"
    )

    # The token holds no claim on the name: a re-created schedule is deleted by the same token.
    recreated = scheduler.create_schedule(**params)
    assert recreated["ScheduleArn"].endswith(f"/default/{name}"), (
        "the re-created schedule ARN does not end with the default group and its name"
    )
    alive = scheduler.get_schedule(Name=name)
    assert alive["State"] == "DISABLED", f"the re-created schedule is {alive['State']!r}"
    scheduler.delete_schedule(Name=name, ClientToken="delete-token-1")
    after = _refusal(lambda: scheduler.get_schedule(Name=name))
    assert after == missing, (
        f"after the same-token delete of the re-created schedule GetSchedule answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
