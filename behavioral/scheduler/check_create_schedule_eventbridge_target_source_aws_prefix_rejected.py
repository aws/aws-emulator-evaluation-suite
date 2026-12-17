"""create-schedule-eventbridge-target-source-aws-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-eventbridge-target-source-aws-prefix-rejected"
GROUP = "eventbridge-target-validation"
SERVICES = ["scheduler"]

_PUT_EVENTS_SOURCE_RULE = r"(?=[/\.\-_A-Za-z0-9]+)((?!aws\.).*)|(\$(\.[\w_-]+(\[(\d+|\*)\])*)*)"
_PROPAGATION_TRIES = 10


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: ``undo()`` must succeed or fail only with a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn):
    """Return (code, message) when ``fn`` is refused; raise when it is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a ClientError, got a successful answer {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EventBridge PutEvents templated target refuses a Source beginning `aws.` and stores no
    schedule; the same Source with the dot moved (`aws_` prefix) is accepted and read back.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_EventBridgeParameters.html
    """
    sch, events, iam = ctx.client("scheduler"), ctx.client("events"), ctx.client("iam")

    bus = ctx.unique_name("sim2real-sch-ebsrc-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-bus/{re.escape(bus)}",
        bus_arn), f"unexpected bus ARN {bus_arn!r}"

    role = ctx.unique_name("sim2real-sch-ebsrc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="to-bus", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="to-bus"),
                             "NoSuchEntity"))

    def schedule(name: str, source: str) -> dict:
        return dict(Name=name, ScheduleExpression="rate(5 days)", State="DISABLED",
                    FlexibleTimeWindow={"Mode": "OFF"},
                    Target={"Arn": bus_arn, "RoleArn": role_arn, "Input": "{\"sku\": \"A-1\"}",
                            "EventBridgeParameters": {"DetailType": "StockLow", "Source": source}})

    ok_name, ok_source = ctx.unique_name("sim2real-sch-ebsrc-ok-"), "aws_inventory.stock"
    for attempt in range(_PROPAGATION_TRIES):
        try:
            sch.create_schedule(**schedule(ok_name, ok_source))
            break
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            # Scheduler checks that it can assume the role, which a new role passes after IAM propagation.
            if exc.response["Error"]["Code"] != "ValidationException" or "assume" not in msg:
                raise
            if attempt + 1 == _PROPAGATION_TRIES:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=ok_name), "ResourceNotFoundException"))
    read = sch.get_schedule(Name=ok_name)["Target"]["EventBridgeParameters"]
    assert read == {"DetailType": "StockLow", "Source": ok_source}, (
        f"GetSchedule shows EventBridgeParameters {read!r}, expected Source {ok_source!r}")

    bad_name, bad_source = ctx.unique_name("sim2real-sch-ebsrc-bad-"), "aws.inventory.stock"
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=bad_name),
                             "ResourceNotFoundException"))
    got = _rejection(lambda: sch.create_schedule(**schedule(bad_name, bad_source)))
    want = ("ValidationException",
            f"1 validation error detected: Value '{bad_source}' at "
            f"'target.eventBridgeParameters.source' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_PUT_EVENTS_SOURCE_RULE}")
    assert got == want, f"a Source starting `aws.` was answered {got!r}, expected {want!r}"

    gone = _rejection(lambda: sch.get_schedule(Name=bad_name))
    assert gone == ("ResourceNotFoundException", f"Schedule {bad_name} does not exist."), (
        f"the refused schedule reads as {gone!r}, expected not found")
    listed = [s["Name"] for page in sch.get_paginator("list_schedules").paginate(
        NamePrefix=bad_name) for s in page["Schedules"]]
    assert bad_name not in listed, f"ListSchedules lists the refused schedule: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
