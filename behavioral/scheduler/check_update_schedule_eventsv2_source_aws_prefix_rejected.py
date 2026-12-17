"""update-schedule-eventsv2-source-aws-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-eventsv2-source-aws-prefix-rejected"
GROUP = "eventsv2-target-validation"
SERVICES = ["scheduler"]

_PATTERN_TEXT = r"(?=[/\.\-_A-Za-z0-9]+)((?!aws\.).*)|(\$(\.[\w_-]+(\[(\d+|\*)\])*)*)"
_ROLE_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The (code, message) pair of the refusal ``fn`` gets; acceptance is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _deadline(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (seconds if left is None else max(5.0, min(seconds, left - 10.0)))


def _bus(ctx, ebv2) -> str:
    """The check's own v2 event bus, once DescribeEventBus reports it ACTIVE."""
    arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-sch-v2upd-bus-"),
                                ClientToken=ctx.unique_name("sim2real-sch-v2upd-"))["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: ebv2.delete_event_bus(EventBusArn=arn),
                             "ResourceNotFoundException"))
    until = _deadline(ctx, 90.0)
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return arn
        if time.monotonic() > until:
            raise AssertionError(f"the v2 bus is {state!r} and never became ACTIVE")
        time.sleep(2)


def _execution_role(ctx, iam, bus_arn: str) -> str:
    """A role trusted by Scheduler in this account whose only grant is PutEvents on the bus."""
    name = ctx.unique_name("sim2real-sch-v2upd-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="bus-put", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bus-put"),
                             "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule refuses an event bus v2 Source starting with `aws.` and the stored target
    keeps its earlier Source, while the same update with Source `awsx.` replaces it.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_UpdateSchedule.html
    """
    sch = ctx.client("scheduler")
    bus_arn = _bus(ctx, ctx.client("eventbridgev2"))
    role_arn = _execution_role(ctx, ctx.client("iam"), bus_arn)
    name = ctx.unique_name("sim2real-sch-v2upd-")

    def body(source: str) -> dict:
        return {
            "Name": name, "ScheduleExpression": "rate(3 days)", "State": "DISABLED",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": bus_arn, "RoleArn": role_arn, "Input": "{\"kind\": \"invoice\"}",
                       "EventBridgePutEventsV2Parameters": {"DetailType": "InvoiceIssued",
                                                            "Source": source}},
        }

    first_source = "billing.invoices"
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            created = sch.create_schedule(**body(first_source))
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role becomes assumable by Scheduler only after IAM propagates it.
            if (err["Code"] != "ValidationException" or "assume" not in err["Message"]
                    or attempt == _ROLE_ATTEMPTS - 1):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:scheduler:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"schedule/default/{re.escape(name)}", created["ScheduleArn"]), (
        f"unexpected ScheduleArn {created['ScheduleArn']!r}")
    before = sch.get_schedule(Name=name)
    assert before["Target"]["EventBridgePutEventsV2Parameters"]["Source"] == first_source, (
        f"the created schedule stores {before['Target']!r}")

    bad_source = "aws.billing.invoices"
    got = _refused(lambda: sch.update_schedule(**body(bad_source)))
    want = ("ValidationException",
            f"1 validation error detected: Value '{bad_source}' at "
            f"'target.eventBridgePutEventsV2Parameters.source' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_PATTERN_TEXT}")
    assert got == want, f"UpdateSchedule with an `aws.` Source answered {got!r}, expected {want!r}"

    kept = sch.get_schedule(Name=name)
    assert kept["Target"]["EventBridgePutEventsV2Parameters"]["Source"] == first_source, (
        f"after the refused update the target reads {kept['Target']!r}, "
        f"expected Source {first_source!r}")
    assert kept["LastModificationDate"] == before["LastModificationDate"], (
        f"the refused update moved LastModificationDate from {before['LastModificationDate']!r} "
        f"to {kept['LastModificationDate']!r}")

    near_source = "awsx.billing.invoices"
    sch.update_schedule(**body(near_source))
    after = sch.get_schedule(Name=name)["Target"]["EventBridgePutEventsV2Parameters"]
    assert after == {"DetailType": "InvoiceIssued", "Source": near_source}, (
        f"the accepted update stored {after!r}, expected Source {near_source!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
