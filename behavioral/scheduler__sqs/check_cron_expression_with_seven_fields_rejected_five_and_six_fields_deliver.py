"""cron-expression-with-seven-fields-rejected-five-and-six-fields-deliver."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-expression-with-seven-fields-rejected-five-and-six-fields-deliver"
GROUP = "cron-grammar"
SERVICES = ["scheduler", "sqs"]

_SIX_FIELDS = "cron(* * * * ? *)"
_FIVE_FIELDS = "cron(* * * * ?)"
_SEVEN_FIELDS = "cron(0 * * * * ? *)"
_ROLE_NOT_ASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_TAG = [{"Key": "sim2real", "Value": "cron-field-count"}]


def _budget(ctx, cap_s: float) -> float:
    """A wait's cap, held under the runner's remaining time."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sender_role(ctx, queue_arn: str) -> str:
    """A role Scheduler may assume that may only send to ``queue_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cronf-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]

    def drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="send-only",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}
        ]}),
    )
    return arn


def _schedule_accepted(ctx, name: str, expression: str, target: dict) -> None:
    """Create an ENABLED recurring schedule, retrying only the role-propagation refusal."""
    sch = ctx.client("scheduler")
    delay = 1.0
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=expression, FlexibleTimeWindow={"Mode": "OFF"},
                State="ENABLED", Target=target,
            )
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _ROLE_NOT_ASSUMABLE or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))


def _refused(ctx, name: str, expression: str, target: dict) -> tuple[str, str]:
    """The (code, message) CreateSchedule answers; an acceptance is cleaned up, then raises."""
    sch = ctx.client("scheduler")
    try:
        made = sch.create_schedule(
            Name=name, ScheduleExpression=expression, FlexibleTimeWindow={"Mode": "OFF"},
            State="ENABLED", Target=target,
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    raise AssertionError(f"CreateSchedule accepted {expression!r}: {made!r}")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A cron() with seven fields is refused and creates nothing, while six fields, and five with
    the year left out, are stored verbatim and each recur, delivering its body more than once.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-cronf-"), tags={"sim2real": "cron-field-count"}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role_arn = _sender_role(ctx, queue_arn)

    six_body = ctx.unique_name("six-")
    five_body = ctx.unique_name("five-")
    six_name = ctx.unique_name("sim2real-xsvc-cronf-six-")
    five_name = ctx.unique_name("sim2real-xsvc-cronf-five-")
    _schedule_accepted(ctx, six_name, _SIX_FIELDS,
                       {"Arn": queue_arn, "RoleArn": role_arn, "Input": six_body})
    _schedule_accepted(ctx, five_name, _FIVE_FIELDS,
                       {"Arn": queue_arn, "RoleArn": role_arn, "Input": five_body})

    seven_name = ctx.unique_name("sim2real-xsvc-cronf-seven-")
    got = _refused(ctx, seven_name, _SEVEN_FIELDS,
                   {"Arn": queue_arn, "RoleArn": role_arn, "Input": "seven"})
    expected = ("ValidationException", f"Invalid Schedule Expression {_SEVEN_FIELDS}.")
    assert got == expected, f"a seven-field cron() was refused with {got!r}, expected {expected!r}"
    try:
        leaked = sch.get_schedule(Name=seven_name)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the refused schedule exists anyway: {leaked!r}")
    expected_missing = ("ResourceNotFoundException", f"Schedule {seven_name} does not exist.")
    assert missing == expected_missing, (
        f"reading the refused schedule gave {missing!r}, expected {expected_missing!r}"
    )

    stored = {n: sch.get_schedule(Name=n)["ScheduleExpression"] for n in (six_name, five_name)}
    assert stored == {six_name: _SIX_FIELDS, five_name: _FIVE_FIELDS}, (
        f"the accepted expressions read back as {sorted(stored.values())!r}"
    )

    # A recurring schedule delivers its body again: each must reach the queue at least twice,
    # as distinct messages.
    seen: dict[str, set[str]] = {six_body: set(), five_body: set()}
    deadline = time.monotonic() + _budget(ctx, 240)
    while not all(len(ids) >= 2 for ids in seen.values()):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"deliveries seen: six-field {len(seen[six_body])}, five-field "
                f"{len(seen[five_body])}; expected at least 2 each"
            )
        wait = int(max(1, min(10, deadline - time.monotonic())))
        for msg in sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=wait
        ).get("Messages", []):
            assert msg["Body"] in seen, f"an unexpected body reached the queue: {msg['Body']!r}"
            seen[msg["Body"]].add(msg["MessageId"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
