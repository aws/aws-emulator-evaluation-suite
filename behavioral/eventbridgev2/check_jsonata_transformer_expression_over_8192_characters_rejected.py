"""jsonata-transformer-expression-over-8192-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-transformer-expression-over-8192-characters-rejected"
GROUP = "subscriber-transformer"
SERVICES = ["eventbridgev2"]

_SETTLE_S = 90.0
_LENGTH_MESSAGE = (
    "1 validation error detected: Value at 'transformer.jsonataConfiguration.expression' "
    "failed to satisfy constraint: Member must have length less than or equal to 8192"
)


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
    arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-behav-ebv2-jt-"),
                                ClientToken=ctx.unique_name("sim2real-jt-tok-"))["EventBusArn"]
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
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-ebv2-jt-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role = ctx.unique_name("sim2real-behav-ebv2-jt-r-")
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


def _expression(size: int) -> str:
    """A JSONata string-literal expression, delimiters included, exactly ``size`` characters long."""
    opening, closing = "{% '", "' %}"
    text = opening + "j" * (size - len(opening) - len(closing)) + closing
    assert len(text) == size, f"built a {len(text)}-character expression, wanted {size}"
    return text


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subscriber's JSONata transformer expression may be 8192 characters long and no longer:
    one character more is refused and creates nothing, and the same name then takes 8192.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-quota.html
    """
    ebv2 = ctx.client("eventbridgev2")
    # Client-side length validation would stop the over-long request before the service sees it.
    unchecked = ctx.client("eventbridgev2", config=Config(parameter_validation=False))
    bus_arn = _own_bus(ctx, ebv2)
    invoke = _own_target(ctx)
    name = ctx.unique_name("sim2real-behav-ebv2-jt-sub-")

    def create(client, size: int):
        return client.create_subscriber(
            Name=name, EventBusArn=bus_arn, ClientToken=ctx.unique_name("sim2real-jt-st-"),
            InvokeConfiguration=invoke, State="STOPPED",
            FilterConfiguration={"Filters": [{"Scope": "DATA", "Pattern": json.dumps({"kind": ["x"]})}]},
            Transformer={"Type": "JSONATA", "JsonataConfiguration": {"Expression": _expression(size)}})

    def track(sub: dict) -> str:
        arn = sub["SubscriberArn"]
        ctx.on_cleanup(_delete_retrying(lambda: ebv2.delete_subscriber(SubscriberArn=arn),
                                        ("ConcurrentModificationException",)))
        return arn

    def refused_create():
        sub = create(unchecked, 8193)
        track(sub)
        return sub

    got = _rejection(refused_create)
    assert got == ("InvalidInputException", _LENGTH_MESSAGE), (
        f"an 8193-character expression answered {got!r}, expected the length refusal"
    )
    listed = ebv2.list_subscribers(EventBusArn=bus_arn, NamePrefix=name)["Subscribers"]
    assert [s["Name"] for s in listed] == [], (
        f"the refused subscriber is listed anyway: {[s['Name'] for s in listed]!r}"
    )

    arn = track(create(ebv2, 8192))
    stored = ebv2.describe_subscriber(SubscriberArn=arn)["Transformer"]
    assert stored["Type"] == "JSONATA", f"the accepted transformer type reads back as {stored['Type']!r}"
    kept = stored["JsonataConfiguration"]["Expression"]
    assert kept == _expression(8192), (
        f"the 8192-character expression reads back as {len(kept)} characters"
    )
    deadline = time.monotonic() + _SETTLE_S
    while (names := [s["Name"] for s in ebv2.list_subscribers(
            EventBusArn=bus_arn, NamePrefix=name)["Subscribers"]]) != [name]:
        assert time.monotonic() < deadline, f"after the accepted create the name prefix lists {names!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
