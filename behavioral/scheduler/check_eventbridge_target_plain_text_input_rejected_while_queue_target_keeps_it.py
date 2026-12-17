"""eventbridge-target-plain-text-input-rejected-while-queue-target-keeps-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-target-plain-text-input-rejected-while-queue-target-keeps-it"
GROUP = "target-input"
SERVICES = ["scheduler"]

_PLAIN = "nightly ledger close"
_AS_JSON = json.dumps({"job": _PLAIN})
_BUS_PARAMETERS = {"DetailType": "LedgerClose", "Source": "com.example.ledger"}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _role(ctx, statements: list[dict]) -> str:
    """A role EventBridge Scheduler may assume, allowed only ``statements``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ebtxt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"),
                             "NoSuchEntity"))
    return arn


def _create_once_role_is_assumable(sched, **request):
    """CreateSchedule, retried with backoff only while the new role cannot yet be assumed."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sched.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An EventBridge templated target needs well-formed JSON Input: plain text is refused for an
    event bus and creates nothing, the same text is kept verbatim for an SQS target, and the text
    wrapped as JSON makes the identical bus schedule acceptable.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_Target.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")

    bus_name = ctx.unique_name("sim2real-ebtxt-bus-")
    bus_arn = events.create_event_bus(Name=bus_name,
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus_name),
                             "ResourceNotFoundException"))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-ebtxt-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _role(ctx, [
        {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
    ])

    def request(name: str, target: dict) -> dict:
        return {"Name": name, "ScheduleExpression": "rate(1 day)", "State": "DISABLED",
                "FlexibleTimeWindow": {"Mode": "OFF"}, "Target": target}

    queue_schedule = ctx.unique_name("sim2real-ebtxt-queue-")
    _create_once_role_is_assumable(sched, **request(
        queue_schedule, {"Arn": queue_arn, "RoleArn": role_arn, "Input": _PLAIN}))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=queue_schedule),
                             "ResourceNotFoundException"))
    kept = sched.get_schedule(Name=queue_schedule)["Target"].get("Input")
    assert kept == _PLAIN, f"the SQS target's plain-text Input read back as {kept!r}"

    bus_target = {"Arn": bus_arn, "RoleArn": role_arn, "EventBridgeParameters": _BUS_PARAMETERS}
    refused_name = ctx.unique_name("sim2real-ebtxt-text-")
    got = _refusal(lambda: sched.create_schedule(
        **request(refused_name, {**bus_target, "Input": _PLAIN})))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=refused_name),
                             "ResourceNotFoundException"))
    want = ("ValidationException",
            "JSON syntax error in input for the target: [Source: REDACTED "
            "(`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]")
    assert got == want, (
        f"plain-text Input for an event bus target was answered {got!r}, expected {want!r}"
    )
    absent = _refusal(lambda: sched.get_schedule(Name=refused_name))
    want_absent = ("ResourceNotFoundException", f"Schedule {refused_name} does not exist.")
    assert absent == want_absent, f"after the refusal GetSchedule answered {absent!r}"

    json_name = ctx.unique_name("sim2real-ebtxt-json-")
    sched.create_schedule(**request(json_name, {**bus_target, "Input": _AS_JSON}))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=json_name),
                             "ResourceNotFoundException"))
    stored = sched.get_schedule(Name=json_name)["Target"]
    got_target = (stored.get("Arn"), stored.get("Input"), stored.get("EventBridgeParameters"))
    assert got_target == (bus_arn, _AS_JSON, _BUS_PARAMETERS), (
        f"the JSON-input bus schedule read back Input {stored.get('Input')!r} and parameters "
        f"{stored.get('EventBridgeParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
