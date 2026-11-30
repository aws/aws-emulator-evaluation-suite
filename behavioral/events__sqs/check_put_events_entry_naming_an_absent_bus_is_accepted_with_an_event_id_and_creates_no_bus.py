"""put-events-entry-naming-an-absent-bus-is-accepted-with-an-event-id-and-creates-no-bus."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-entry-naming-an-absent-bus-is-accepted-with-an-event-id-and-creates-no-bus"
GROUP = "put-events"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.absent-bus"
_DETAIL_TYPE = "StockCounted"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget_s(ctx, wanted: float) -> float:
    """``wanted`` seconds, cut to the time left minus a cleanup margin, never under half of it."""
    left = ctx.time_left()
    return wanted if left is None else max(1.0, min(wanted, max(left - 60.0, left / 2)))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _entry(bus: str, marker: str) -> dict:
    return {
        "EventBusName": bus,
        "Source": _SOURCE,
        "DetailType": _DETAIL_TYPE,
        "Detail": json.dumps({"marker": marker}),
    }


def _rows(resp: dict) -> list:
    """Each response entry as 'ok' or its (ErrorCode, ErrorMessage)."""
    return [
        (e["ErrorCode"], e.get("ErrorMessage", "")) if "ErrorCode" in e else "ok"
        for e in resp["Entries"]
    ]


def _drain(sqs, url: str) -> list[str]:
    """Receive and delete what the queue holds now; return the ``detail.marker`` of each event."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    markers = []
    for msg in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        markers.append(json.loads(msg["Body"]).get("detail", {}).get("marker"))
    return markers


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PutEvents accepts an entry naming a bus that was never created and gives it its own EventId,
    while the bus still reads as not found and the batch's live-bus entry is delivered.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    live = ctx.unique_name("sim2real-behav-present-")
    absent = ctx.unique_name("sim2real-behav-absent-")
    events.create_event_bus(Name=live, Tags=[{"Key": "sim2real", "Value": "absent-bus"}])
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=live), "ResourceNotFoundException")
    )

    rule = ctx.unique_name("sim2real-behav-present-r-")
    pattern = json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]})
    rule_arn = events.put_rule(Name=rule, EventBusName=live, EventPattern=pattern)["RuleArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: events.delete_rule(Name=rule, EventBusName=live, Force=True),
            "ResourceNotFoundException",
        )
    )
    queue = ctx.unique_name("sim2real-behav-present-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": "absent-bus"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=rule, EventBusName=live, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=live, Ids=["q"]),
            "ResourceNotFoundException",
        )
    )
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"

    # Positive control: the live bus alone delivers. A just-created rule may miss its first
    # event, so a fresh marker is sent every 10 s until one arrives.
    seen: set = set()
    sent: list = []
    timeout_s = _budget_s(ctx, 120.0)
    deadline = time.monotonic() + timeout_s
    last_send = -1e9
    while not (seen & set(sent)):
        if time.monotonic() - last_send >= 10.0:
            sent.append(f"control-{len(sent)}")
            lone = events.put_events(Entries=[_entry(live, sent[-1])])
            assert _rows(lone) == ["ok"], f"the live-bus entry alone was refused: {_rows(lone)!r}"
            last_send = time.monotonic()
        seen.update(_drain(sqs, url))
        expired = time.monotonic() >= deadline
        if expired and timeout_s < 120.0:
            raise TimeoutError(
                "control markers never reached the queue: the run budget ended first; not graded"
            )
        assert not expired, f"control markers {sent!r} never reached the queue"

    mixed = events.put_events(Entries=[_entry(live, "mixed"), _entry(absent, "mixed")])
    got = (mixed["FailedEntryCount"], _rows(mixed))
    assert got == (0, ["ok", "ok"]), (
        f"both entries of the mixed batch are accepted, got FailedEntryCount and rows {got!r}"
    )
    ids = [e.get("EventId") for e in mixed["Entries"]]
    assert all(ids) and ids[0] != ids[1], (
        f"each accepted entry carries its own EventId; present={[bool(i) for i in ids]!r} "
        f"distinct={len(set(ids)) == len(ids)}"
    )

    found = events.describe_event_bus(Name=live)
    assert found["Name"] == live, f"DescribeEventBus on the live bus named {found.get('Name')!r}"

    code, message = _refusal(lambda: events.describe_event_bus(Name=absent))
    got_bus = (code, message.replace(absent, "<bus>"))
    want_bus = ("ResourceNotFoundException", "Event bus <bus> does not exist.")
    assert got_bus == want_bus, (
        f"accepting the entry must not create the bus: DescribeEventBus gave {got_bus!r}, "
        f"expected {want_bus!r}"
    )

    arrived: list = []
    mixed_timeout_s = _budget_s(ctx, 120.0)
    mixed_deadline = time.monotonic() + mixed_timeout_s
    while "mixed" not in arrived:
        arrived.extend(_drain(sqs, url))
        expired = time.monotonic() >= mixed_deadline
        if expired and mixed_timeout_s < 120.0:
            raise TimeoutError(
                "the accepted live-bus entry of the mixed batch was never delivered: the run "
                "budget ended first; not graded"
            )
        assert not expired, (
            f"the accepted live-bus entry of the mixed batch was never delivered; saw {arrived!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
