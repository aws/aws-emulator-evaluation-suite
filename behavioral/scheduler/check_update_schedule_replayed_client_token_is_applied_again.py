"""update-schedule-replayed-client-token-is-applied-again."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-replayed-client-token-is-applied-again"
GROUP = "idempotency"
SERVICES = ["scheduler"]

_FAR_FUTURE = "at(2035-06-15T09:30:00)"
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


def _own_queue_and_role(ctx):
    """A queue plus a role Scheduler may assume that may only send to that queue."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-upd-tok-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-upd-tok-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    send_only = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="send-to-own-queue",
                        PolicyDocument=json.dumps(send_only))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-to-own-queue"),
        "NoSuchEntity",
    ))
    return queue_arn, role_arn


def _create_once_role_is_assumable(scheduler, **params):
    """CreateSchedule, retried with backoff only while the new role is not yet assumable."""
    delay = 1.0
    for attempt in range(_ROLE_RETRY_ATTEMPTS):
        try:
            return scheduler.create_schedule(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago is refused until IAM propagation completes.
            if (err["Code"] != "ValidationException" or "assume the role" not in err["Message"]
                    or attempt == _ROLE_RETRY_ATTEMPTS - 1):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule does not deduplicate on ClientToken: replaying an earlier token with its
    parameters re-applies them over a later update, and reusing a token with new parameters is
    accepted too, so the stored schedule is always the last call's parameters.
    """
    scheduler = ctx.client("scheduler")
    queue_arn, role_arn = _own_queue_and_role(ctx)
    name = ctx.unique_name("sim2real-upd-tok-")
    # Never fires: DISABLED, and its single occurrence lies years ahead.
    common = {
        "Name": name,
        "ScheduleExpression": _FAR_FUTURE,
        "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "{\"probe\": \"token\"}"},
    }
    created = _create_once_role_is_assumable(scheduler, Description="initial", **common)
    ctx.on_cleanup(_teardown(lambda: scheduler.delete_schedule(Name=name),
                             "ResourceNotFoundException"))
    arn = created["ScheduleArn"]

    def described() -> str:
        return scheduler.get_schedule(Name=name).get("Description")

    first = scheduler.update_schedule(Description="alpha", ClientToken="token-alpha", **common)
    assert first["ScheduleArn"] == arn, "the first update returned a different schedule ARN"
    assert described() == "alpha", f"after the first update Description is {described()!r}"

    second = scheduler.update_schedule(Description="beta", ClientToken="token-beta", **common)
    assert second["ScheduleArn"] == arn, "the second update returned a different schedule ARN"
    assert described() == "beta", f"after the second update Description is {described()!r}"

    replay = scheduler.update_schedule(Description="alpha", ClientToken="token-alpha", **common)
    assert replay["ScheduleArn"] == arn, "the replayed update returned a different schedule ARN"
    after_replay = described()
    assert after_replay == "alpha", (
        f"replaying the first update's ClientToken left Description {after_replay!r}; "
        "it is expected to be applied again and overwrite 'beta' with 'alpha'"
    )

    reused = scheduler.update_schedule(Description="gamma", ClientToken="token-alpha", **common)
    assert reused["ScheduleArn"] == arn, "the reused-token update returned a different ARN"
    final = scheduler.get_schedule(Name=name)
    assert final.get("Description") == "gamma", (
        f"reusing a ClientToken with a new Description left {final.get('Description')!r}, "
        "expected the new value 'gamma'"
    )
    assert (final["State"], final["ScheduleExpression"]) == ("DISABLED", _FAR_FUTURE), (
        f"the updates changed State/expression to {(final['State'], final['ScheduleExpression'])!r}"
    )
    assert final["Target"]["Arn"] == queue_arn, "the updates changed the target queue"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
