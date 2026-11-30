"""subscriber-filters-over-combined-size-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscriber-filters-over-combined-size-rejected"
GROUP = "subscriber-filtering"
SERVICES = ["eventbridgev2"]

_SETTLE_S = 90.0
_SIZE_MESSAGE = "FilterConfiguration exceeds maximum size of 4096 bytes"


def _rejection(fn):
    """(code, message) of the refusal ``fn`` raises; a success is a failure naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _delete_retrying(delete, busy: tuple[str, ...]):
    """A cleanup that deletes once the resource is free; not-found means already gone."""

    def undo() -> None:
        delay = 2.0
        for attempt in range(10):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in busy or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)

    return undo


def _own_bus(ctx, ebv2) -> str:
    arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-behav-ebv2-fsz-"),
                                ClientToken=ctx.unique_name("sim2real-fsz-tok-"))["EventBusArn"]
    ctx.on_cleanup(_delete_retrying(lambda: ebv2.delete_event_bus(EventBusArn=arn),
                                    ("InvalidStateException", "ConcurrentModificationException")))
    deadline = time.monotonic() + _SETTLE_S
    while (state := ebv2.describe_event_bus(EventBusArn=arn)["State"]) != "ACTIVE":
        assert time.monotonic() < deadline, f"bus stayed {state!r} instead of becoming ACTIVE"
        time.sleep(2)
    return arn


def _own_target(ctx) -> dict:
    """An InvokeConfiguration naming a queue and a role that may send to it, both the check's own."""
    sqs, iam = ctx.client("sqs"), ctx.client("iam")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-ebv2-fsz-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role = ctx.unique_name("sim2real-behav-ebv2-fsz-r-")
    role_arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
                               AssumeRolePolicyDocument=json.dumps({
                                   "Version": "2012-10-17",
                                   "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                  "Principal": {"Service": "events.amazonaws.com"}}]}),
                               )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver"))
    return {"RoleArn": role_arn, "TargetArn": queue_arn, "SqsParameters": {}}


def _pattern(key: str, size: int) -> str:
    """An exact-match pattern on ``key`` that is exactly ``size`` characters long."""
    empty = json.dumps({key: [""]})
    text = json.dumps({key: ["p" * (size - len(empty))]})
    assert len(text) == size, f"built a {len(text)}-character pattern, wanted {size}"
    return text


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The 4096-byte filter budget spans every filter of a subscriber: two filters each accepted
    alone are refused together, while a smaller pair under the same name is accepted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-quota.html
    """
    ebv2 = ctx.client("eventbridgev2")
    bus_arn = _own_bus(ctx, ebv2)
    invoke = _own_target(ctx)

    def create(name: str, filters: list[dict]):
        return ebv2.create_subscriber(
            Name=name, EventBusArn=bus_arn, ClientToken=ctx.unique_name("sim2real-fsz-st-"),
            InvokeConfiguration=invoke, State="STOPPED",
            FilterConfiguration={"Filters": filters})

    def track(sub: dict) -> str:
        arn = sub["SubscriberArn"]
        ctx.on_cleanup(_delete_retrying(lambda: ebv2.delete_subscriber(SubscriberArn=arn),
                                        ("ConcurrentModificationException",)))
        return arn

    big_data = {"Scope": "DATA", "Pattern": _pattern("order", 2048)}
    big_meta = {"Scope": "METADATA", "Pattern": _pattern("tenant", 2048)}

    # Each half of the refused pair is accepted on its own.
    for single in (big_data, big_meta):
        arn = track(create(ctx.unique_name("sim2real-behav-ebv2-fsz-one-"), [single]))
        stored = ebv2.describe_subscriber(SubscriberArn=arn)["FilterConfiguration"]["Filters"]
        assert [(f["Scope"], f["Pattern"]) for f in stored] == [(single["Scope"], single["Pattern"])], (
            f"a lone {single['Scope']} filter was stored as {[(f['Scope'], len(f['Pattern'])) for f in stored]!r}"
        )

    name = ctx.unique_name("sim2real-behav-ebv2-fsz-pair-")

    def refused_create():
        sub = create(name, [big_data, big_meta])
        track(sub)
        return sub

    got = _rejection(refused_create)
    assert got == ("InvalidInputException", _SIZE_MESSAGE), (
        f"two 2048-character filters answered {got!r}, expected the combined-size refusal"
    )
    listed = ebv2.list_subscribers(EventBusArn=bus_arn, NamePrefix=name)["Subscribers"]
    assert [s["Name"] for s in listed] == [], (
        f"the refused subscriber is listed anyway: {[s['Name'] for s in listed]!r}"
    )

    small = [{"Scope": "DATA", "Pattern": _pattern("order", 1950)},
             {"Scope": "METADATA", "Pattern": _pattern("tenant", 1950)}]
    arn = track(create(name, small))
    stored = ebv2.describe_subscriber(SubscriberArn=arn)["FilterConfiguration"]["Filters"]
    assert sorted((f["Scope"], f["Pattern"]) for f in stored) == sorted(
        (f["Scope"], f["Pattern"]) for f in small), (
        f"the accepted pair was stored as {sorted((f['Scope'], len(f['Pattern'])) for f in stored)!r}"
    )
    deadline = time.monotonic() + _SETTLE_S
    while (names := [s["Name"] for s in ebv2.list_subscribers(
            EventBusArn=bus_arn, NamePrefix=name)["Subscribers"]]) != [name]:
        assert time.monotonic() < deadline, f"after the accepted retry the name prefix lists {names!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
