"""delete-schedule-replayed-client-token-after-delete-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schedule-replayed-client-token-after-delete-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]

_ASSUME_PENDING = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs):
    """ARN of a queue of the check's own."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-dt-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return arn["QueueArn"]


def _sender_role(ctx, iam, queue_arn):
    """A role scheduler.amazonaws.com may assume, allowed to send to ``queue_arn`` only."""
    name = ctx.unique_name("sim2real-dt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    send = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn,
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _create_disabled(sch, name, queue_arn, role_arn):
    """Create a DISABLED schedule on the queue, waiting out the new role's trust propagation."""
    for attempt in range(8):
        try:
            return sch.create_schedule(
                Name=name,
                ScheduleExpression="rate(1 day)",
                FlexibleTimeWindow={"Mode": "OFF"},
                State="DISABLED",
                Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": "unused"},
            )
        except ClientError as err:
            got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
            if got != _ASSUME_PENDING:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the role never became assumable: {_ASSUME_PENDING!r}")


def _error(call):
    """(code, message) of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSchedule replayed with the ClientToken of a delete that succeeded is refused as not
    found, and the same token then deletes a schedule recreated under that name.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    queue_arn = _queue(ctx, sqs)
    role_arn = _sender_role(ctx, iam, queue_arn)

    name = ctx.unique_name("sim2real-dt-")
    first = _create_disabled(sch, name, queue_arn, role_arn)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    token = uuid.uuid4().hex
    not_found = ("ResourceNotFoundException", f"Schedule {name} does not exist.")

    sch.delete_schedule(Name=name, ClientToken=token)
    gone = _error(lambda: sch.get_schedule(Name=name))
    assert gone == not_found, f"GetSchedule after the delete gave {gone!r}"

    replay = _error(lambda: sch.delete_schedule(Name=name, ClientToken=token))
    assert replay == not_found, f"the delete replayed with its token gave {replay!r}"
    still = _error(lambda: sch.get_schedule(Name=name))
    assert still == not_found, f"GetSchedule after the replay gave {still!r}"

    second = _create_disabled(sch, name, queue_arn, role_arn)
    assert second["ScheduleArn"] == first["ScheduleArn"], "the recreated schedule has another ARN"
    live = sch.get_schedule(Name=name)
    assert live["Target"]["Arn"] == queue_arn, "the recreated schedule lost its queue target"
    sch.delete_schedule(Name=name, ClientToken=token)
    final = _error(lambda: sch.get_schedule(Name=name))
    assert final == not_found, f"GetSchedule after the token's third delete gave {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
