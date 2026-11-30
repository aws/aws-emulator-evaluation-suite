"""update-schedule-replayed-client-token-with-identical-parameters-succeeds."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-replayed-client-token-with-identical-parameters-succeeds"
GROUP = "idempotency"
SERVICES = ["iam", "scheduler", "sqs"]

_ROLE_NOT_ASSUMABLE_YET = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: a delete error other than ``not_found`` propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying an UpdateSchedule with its client token and identical parameters succeeds
    with the same ARN, keeps the schedule's CreationDate and leaves exactly the sent values."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")

    q_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-updtok-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=q_url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role_name = ctx.unique_name("sim2real-updtok-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="sqs-send-own",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": q_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="sqs-send-own"),
        "NoSuchEntity",
    ))

    name = ctx.unique_name("sim2real-updtok-")

    def body(description: str, token: str) -> dict:
        return {
            "Name": name,
            "State": "DISABLED",
            "ScheduleExpression": "rate(3 days)",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": q_arn, "RoleArn": role_arn},
            "Description": description,
            "ClientToken": token,
        }

    # A freshly created role is accepted only once its trust policy has propagated.
    for attempt in range(10):
        try:
            created = scheduler.create_schedule(**body("as-created", f"{name}-c"[-64:]))
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _ROLE_NOT_ASSUMABLE_YET or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=name), "ResourceNotFoundException"
    ))

    token_one = f"{name}-u1"[-64:]
    first = scheduler.update_schedule(**body("first-update", token_one))
    assert first["ScheduleArn"] == created["ScheduleArn"], (
        "UpdateSchedule returned an ARN different from the one CreateSchedule minted"
    )
    after_first = scheduler.get_schedule(Name=name)
    assert after_first["Description"] == "first-update", (
        f"the first update left Description {after_first['Description']!r}"
    )

    replay = scheduler.update_schedule(**body("first-update", token_one))
    assert replay["ScheduleArn"] == first["ScheduleArn"], (
        "the replayed UpdateSchedule returned an ARN different from the original call's"
    )
    final = scheduler.get_schedule(Name=name)
    sent = body("first-update", token_one)
    observed = {
        "Description": final["Description"],
        "ScheduleExpression": final["ScheduleExpression"],
        "State": final["State"],
        "TargetArn": final["Target"]["Arn"],
    }
    expected = {
        "Description": sent["Description"],
        "ScheduleExpression": sent["ScheduleExpression"],
        "State": sent["State"],
        "TargetArn": q_arn,
    }
    assert observed == expected, (
        f"after the replay the schedule reads {observed!r}, expected {expected!r}"
    )
    assert final["CreationDate"] == after_first["CreationDate"], (
        f"the replay changed CreationDate from {after_first['CreationDate']!r} "
        f"to {final['CreationDate']!r}, as if the schedule were recreated"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
