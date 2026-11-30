"""put-events-before-bus-active-refused-or-published-and-replay-shows-which."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-before-bus-active-refused-or-published-and-replay-shows-which"
GROUP = "put-events"
SERVICES = ["eventbridgev2", "iam", "sqs"]

_SETTLE_CAP_S = 90.0
_WARM_CAP_S = 180.0
_REPLAY_CAP_S = 240.0
_REFUSED = (
    "InvalidStateException",
    "EventBus is in invalid state for PutEventsPutRawEvents. "
    "Must be in one of [ACTIVE, UPDATING, UPDATE_FAILED]",
)
_SOURCE = "sim2real.lifecycle"
_PRIME = "prime-"


def _cap(ctx, cap_s: float) -> float:
    """A wait's deadline in seconds: ``cap_s``, cut to the runner's time left less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _gone_on(undo, *missing: str):
    """Cleanup that runs ``undo``; only a ``missing`` code counts as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _bus_cleanup(ebv2, bus_arn: str):
    """Delete the bus, backing off while it is mid-transition or a subscriber is still leaving."""

    def run_it() -> None:
        pause = 1.0
        for _ in range(12):
            try:
                ebv2.delete_event_bus(EventBusArn=bus_arn)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("InvalidStateException", "ResourceInUseException"):
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        raise AssertionError("the bus could not be deleted: it stayed busy")

    return run_it


def _until_active(ctx, ebv2, bus_arn: str) -> dict:
    """DescribeEventBus once the bus is ACTIVE; a *_FAILED state or the deadline raises."""
    deadline = time.monotonic() + _cap(ctx, _SETTLE_CAP_S)
    while True:
        bus = ebv2.describe_event_bus(EventBusArn=bus_arn)
        if bus["State"] == "ACTIVE":
            return bus
        if bus["State"].endswith("_FAILED") or time.monotonic() > deadline:
            raise AssertionError(f"the bus ended at {bus['State']!r}, not ACTIVE")
        time.sleep(2)


def _entry(marker: str, group: str) -> dict:
    return {
        "Source": _SOURCE,
        "DetailType": "LifecycleProbe",
        "Detail": json.dumps({"marker": marker}),
        "SystemMetadata": {"EventGroupId": group},
    }


def _accepted(answer: dict, when: str) -> str:
    """The EventId of the one entry ``answer`` published; anything else raises."""
    assert answer.get("FailedEntryCount") == 0, f"PutEvents {when} reported a failure: {answer!r}"
    entries = answer.get("Entries", [])
    assert len(entries) == 1 and entries[0].get("SuccessCode") == "PUBLISHED", (
        f"PutEvents {when} did not publish its one entry: {entries!r}"
    )
    event_id = entries[0].get("EventId")
    assert isinstance(event_id, str) and 1 <= len(event_id) <= 128, (
        f"PutEvents {when} returned an EventId of the wrong shape (length 1-128 expected): "
        f"{type(event_id).__name__} of length {len(event_id or '')}"
    )
    return event_id


def _queue(ctx, sqs, label: str, fifo: bool) -> tuple[str, str]:
    """(url, arn) of a new queue whose policy lets EventBridge send to it."""
    name = ctx.unique_name(f"sim2real-xsvc-ebv2-{label}-") + (".fifo" if fifo else "")
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"} if fifo else {}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_gone_on(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _delivery_role(ctx, queue_arns: list[str]) -> str:
    """ARN of a role EventBridge assumes to send to ``queue_arns`` and nothing else."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ebv2-deliver-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_on(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone_on(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                            "NoSuchEntity"))
    return arn


def _subscribe(ctx, ebv2, bus_arn: str, invoke: dict, **extra) -> str:
    sub_arn = ebv2.create_subscriber(
        Name=ctx.unique_name("sim2real-xsvc-ebv2-sub-"),
        EventBusArn=bus_arn,
        ClientToken=ctx.unique_name("sim2real-st-"),
        InvokeConfiguration=invoke,
        Tags={"sim2real": CHECK},
        **extra,
    )["SubscriberArn"]
    ctx.on_cleanup(_gone_on(lambda: ebv2.delete_subscriber(SubscriberArn=sub_arn),
                            "ResourceNotFoundException"))
    return sub_arn


def _take(sqs, url: str, **receive) -> list[dict]:
    """One receive on ``url``; every message it returns is deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                              **receive).get("Messages", [])
    for message in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])
    return got


def _prime(ctx, ebv2, sqs, bus_arn: str, group: str, url: str) -> None:
    """Publish a priming event every few seconds until one reaches ``url``.

    A new role and subscriber take a moment to become usable; the graded replay starts after.
    """
    deadline = time.monotonic() + _cap(ctx, _WARM_CAP_S)
    next_put = 0.0
    while True:
        if time.monotonic() >= next_put:
            _accepted(ebv2.put_events(EventBusArn=bus_arn, Entries=[
                _entry(ctx.unique_name(_PRIME), group)]), "for priming")
            next_put = time.monotonic() + 5.0
        if any(_PRIME in message["Body"] for message in _take(sqs, url)):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"no priming event reached its queue in {_WARM_CAP_S}s")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutEvents on a bus that is not yet ACTIVE is refused with InvalidStateException or
    publishes; once the bus is ACTIVE, and right after UpdateEventBus, PutEvents publishes. A FIFO
    subscriber replaying the bus from its horizon delivers exactly the published events, in order.
    """
    ebv2 = ctx.client("eventbridgev2")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-ebv2-young-")
    group = ctx.unique_name("sim2real-grp-")

    created = ebv2.create_event_bus(Name=name, ClientToken=ctx.unique_name("sim2real-ct-"),
                                    Tags={"sim2real": CHECK})
    bus_arn = created["EventBusArn"]
    ctx.on_cleanup(_bus_cleanup(ebv2, bus_arn))
    arn_shape = (rf"arn:aws:events:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                 rf":event-busv2/{re.escape(name)}/[a-z0-9]{{25}}")
    assert re.fullmatch(arn_shape, bus_arn), (
        f"CreateEventBus returned an ARN not of the form "
        f"arn:aws:events:<region>:<account>:event-busv2/{name}/<25 chars>"
    )
    assert created["State"] in ("CREATING", "ACTIVE"), (
        f"CreateEventBus answered state {created['State']!r}"
    )

    early = ctx.unique_name("early-")
    expected_order: list[str] = []
    event_ids: dict[str, str] = {}
    try:
        answer = ebv2.put_events(EventBusArn=bus_arn, Entries=[_entry(early, group)])
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        assert refused == _REFUSED, (
            f"PutEvents before the bus was ACTIVE was refused with {refused!r}, "
            f"expected {_REFUSED!r}"
        )
    else:
        event_ids[early] = _accepted(answer, "before the bus was ACTIVE")
        expected_order.append(early)

    _until_active(ctx, ebv2, bus_arn)
    active = ctx.unique_name("active-")
    event_ids[active] = _accepted(
        ebv2.put_events(EventBusArn=bus_arn, Entries=[_entry(active, group)]),
        "on the ACTIVE bus")
    expected_order.append(active)

    description = "lifecycle probe bus, described after its update"
    updated = ebv2.update_event_bus(EventBusArn=bus_arn, Description=description)
    assert updated["State"] in ("UPDATING", "ACTIVE"), (
        f"UpdateEventBus answered state {updated['State']!r}"
    )
    updated_marker = ctx.unique_name("updated-")
    event_ids[updated_marker] = _accepted(
        ebv2.put_events(EventBusArn=bus_arn, Entries=[_entry(updated_marker, group)]),
        "right after UpdateEventBus")
    expected_order.append(updated_marker)
    assert len(set(event_ids.values())) == len(event_ids), "two published events share an EventId"

    settled = _until_active(ctx, ebv2, bus_arn)
    assert settled.get("Description") == description, (
        f"DescribeEventBus shows Description {settled.get('Description')!r}, "
        f"expected {description!r}"
    )

    prime_url, prime_arn = _queue(ctx, sqs, "prime", fifo=False)
    replay_url, replay_arn = _queue(ctx, sqs, "replay", fifo=True)
    role_arn = _delivery_role(ctx, [prime_arn, replay_arn])
    _subscribe(ctx, ebv2, bus_arn, {"RoleArn": role_arn, "TargetArn": prime_arn,
                                    "SqsParameters": {}})
    _prime(ctx, ebv2, sqs, bus_arn, group, prime_url)

    _subscribe(
        ctx, ebv2, bus_arn,
        {"RoleArn": role_arn, "TargetArn": replay_arn, "SqsParameters": {
            "MessageGroupId": "{% $events.SystemMetadata.EventGroupId %}",
            "MessageDeduplicationId": "{% $events.SystemMetadata.`aws:EventId` %}"}},
        Type="FIFO", StartingPosition="POINT_IN_TIME",
        PointInTimeConfiguration={"PointType": "HORIZON"},
        Transformer={"Type": "JSONATA", "JsonataConfiguration": {
            "Expression": "{% $events.Data.detail.marker %}"}},
    )

    # The bus keeps its events in one group, so the replay hands them over in publish order:
    # once the last graded event has arrived, every event published before it has too.
    delivered: list[tuple[str, str]] = []
    deadline = time.monotonic() + _cap(ctx, _REPLAY_CAP_S)
    while updated_marker not in [body for body, _ in delivered]:
        for message in _take(sqs, replay_url,
                             MessageSystemAttributeNames=["MessageDeduplicationId"]):
            if not message["Body"].startswith(_PRIME):
                delivered.append(
                    (message["Body"], message["Attributes"]["MessageDeduplicationId"]))
        if updated_marker not in [body for body, _ in delivered] and (
                time.monotonic() > deadline):
            raise AssertionError(
                f"the horizon replay delivered {[b for b, _ in delivered]!r} within "
                f"{_REPLAY_CAP_S}s, never the last published event")

    assert [body for body, _ in delivered] == expected_order, (
        f"the horizon replay delivered {[b for b, _ in delivered]!r}, expected exactly the "
        f"published events in order {expected_order!r}"
    )
    for body, dedup_id in delivered:
        assert dedup_id == event_ids[body], (
            f"the event marked {body!r} arrived under an id that is not the EventId PutEvents "
            f"returned for it"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
