"""target-without-arn-refused-while-queue-arn-twin-delivers."""
from __future__ import annotations

import datetime
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-without-arn-refused-while-queue-arn-twin-delivers"
GROUP = "target-validation"
SERVICES = ["scheduler", "sqs"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal; response {got!r}")


def _teardown(undo, *gone_codes: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return _run


def _make_queue(ctx, sqs) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-schq-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _make_send_role(ctx, iam, queue_arn: str) -> str:
    """A role the scheduler may assume that grants SendMessage on one queue only."""
    name = ctx.unique_name("sim2real-xsvc-schr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-one-queue", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="send-one-queue"),
        "NoSuchEntity"))
    return arn


_ASSUME_NOT_YET = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."


def _create_when_role_assumable(scheduler, build) -> dict:
    """CreateSchedule of ``build()``, retried while a fresh role is not yet assumable (IAM propagation)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return scheduler.create_schedule(**build())
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _ASSUME_NOT_YET or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _assert_no_schedule(scheduler, name: str, what: str) -> None:
    """GetSchedule of ``name`` answers ResourceNotFoundException naming it as absent."""
    code, message = _refusal(lambda: scheduler.get_schedule(Name=name))
    assert code == "ResourceNotFoundException", (
        f"{what} reads back with code {code!r}, expected 'ResourceNotFoundException'")
    assert message.startswith("Schedule ") and message.endswith(" does not exist.") and name in message, (
        f"{what} reads back with message {message!r}, expected 'Schedule <name> does not exist.' "
        "naming the schedule")


def _receive_body(sqs, url: str, want: str, budget_s: float) -> list[str]:
    """Bodies received until one equals ``want``; raises when the budget runs out first."""
    deadline = time.monotonic() + budget_s
    seen: list[str] = []
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=10).get("Messages", [])
        for m in msgs:
            seen.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if want in seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the scheduled message {want!r} never reached the queue in {budget_s:.0f}s; "
                f"bodies seen {seen!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateSchedule of a one-time schedule refuses a Target that names a role but no Arn, and
    creates nothing; the same request adding the queue's ARN is accepted and its run sends the Input
    to that queue.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")
    unchecked = ctx.client("scheduler", config=Config(parameter_validation=False))

    url, queue_arn = _make_queue(ctx, sqs)
    role_arn = _make_send_role(ctx, iam, queue_arn)
    payload = f"scheduled-{ctx.unique_name('p-')}"

    name = ctx.unique_name("sim2real-xsvc-arn-")
    ctx.on_cleanup(_teardown(lambda n=name: scheduler.delete_schedule(Name=n),
                             "ResourceNotFoundException"))

    def _request(target: dict) -> dict:
        # The one-time run is set a minute ahead of the live clock at each attempt.
        fire_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=70)
        return {
            "Name": name,
            "ScheduleExpression": f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})",
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": target,
        }

    code, message = _refusal(lambda: unchecked.create_schedule(
        **_request({"RoleArn": role_arn, "Input": payload})))
    expected = ("ValidationException",
                "1 validation error detected: Value null at 'target.arn' failed to satisfy "
                "constraint: Member must not be null")
    assert (code, message) == expected, f"Target without Arn answered {(code, message)!r}, expected {expected!r}"

    _assert_no_schedule(scheduler, name, "the refused schedule")

    created = _create_when_role_assumable(
        scheduler, lambda: _request({"Arn": queue_arn, "RoleArn": role_arn, "Input": payload}))
    want_arn = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{name}"
    assert created["ScheduleArn"] == want_arn, (
        f"the twin's ScheduleArn was {created['ScheduleArn']!r}, expected {want_arn!r}")

    stored = scheduler.get_schedule(Name=name)
    assert stored["Target"]["Arn"] == queue_arn, (
        f"the twin's stored Target.Arn is {stored['Target'].get('Arn')!r}, expected the queue ARN")

    seen = _receive_body(sqs, url, payload, budget_s=max(30.0, min(240.0, ctx.time_left() - 60)))
    # Delivery is at least once, so a repeat of the same Input is allowed; nothing else is.
    assert set(seen) == {payload}, f"the queue received {seen!r}, expected only the scheduled Input"

    scheduler.delete_schedule(Name=name)
    _assert_no_schedule(scheduler, name, "the deleted twin")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
