"""put-events-identical-entries-each-get-their-own-event-id-and-each-is-delivered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-identical-entries-each-get-their-own-event-id-and-each-is-delivered"
GROUP = "put-events"
SERVICES = ["events"]

_DETAIL_TYPE = "sim2real-twin"
_TARGET_ID = "twin-queue"
_EVENT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _collect(sqs, queue_url: str, into: dict, deadline: float) -> None:
    """Receive once, keep each delivered envelope by its event id, and delete what was read."""
    wait = int(max(0.0, min(5.0, deadline - time.monotonic())))
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=wait).get("Messages", [])
    for msg in got:
        env = json.loads(msg["Body"])
        into.setdefault(env["id"], env)
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutEvents never merges identical entries: two byte-identical entries in one request and the
    same entry sent again each get a distinct EventId, and each reaches the target under its id.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-putevents.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-twin-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-twin-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda b=bus: events.delete_event_bus(Name=b),
                             "ResourceNotFoundException"))

    source = ctx.unique_name("sim2real.twin.")
    rule = ctx.unique_name("sim2real-twin-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": [source], "detail-type": [_DETAIL_TYPE]}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule, b=bus: events.delete_rule(Name=r, EventBusName=b),
                             "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "TwinRuleSends",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus,
                               Targets=[{"Id": _TARGET_ID, "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda r=rule, b=bus: events.remove_targets(Rule=r, EventBusName=b, Ids=[_TARGET_ID]),
        "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"

    arrived: dict = {}
    # A rule's new target may miss the first events, so probe until one probe event is delivered.
    probe_ids: set = set()
    for attempt in range(10):
        sent = events.put_events(Entries=[{
            "EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
            "Detail": json.dumps({"warm": attempt}),
        }])
        assert sent["FailedEntryCount"] == 0, f"a probe event was refused: {sent['Entries']!r}"
        probe_ids.add(sent["Entries"][0]["EventId"])
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not probe_ids & set(arrived):
            _collect(sqs, queue_url, arrived, deadline)
        if probe_ids & set(arrived):
            break
    assert probe_ids & set(arrived), f"none of {len(probe_ids)} probe events reached the queue"

    twin = {"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
            "Detail": json.dumps({"order": ctx.unique_name("twin-"), "qty": 2})}
    pair = events.put_events(Entries=[dict(twin), dict(twin)])
    assert pair["FailedEntryCount"] == 0 and len(pair["Entries"]) == 2, (
        f"both identical entries must be accepted, got {pair['Entries']!r}"
    )
    again = events.put_events(Entries=[dict(twin)])
    assert again["FailedEntryCount"] == 0 and len(again["Entries"]) == 1, (
        f"the same entry sent again must be accepted, got {again['Entries']!r}"
    )
    ids = [e.get("EventId") for e in pair["Entries"] + again["Entries"]]
    malformed = [i for i in ids if not (isinstance(i, str) and _EVENT_ID.match(i))]
    assert malformed == [], f"{len(malformed)} EventId(s) are not lower-case UUIDs: {malformed!r}"
    assert len(set(ids)) == 3, (
        f"three identical entries must get three distinct EventIds, got {len(set(ids))} distinct"
    )

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 60.0))
    while not set(ids) <= set(arrived):
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{len(set(ids) - set(arrived))} of the 3 identical events never reached the queue"
            )
        _collect(sqs, queue_url, arrived, deadline)

    expected = json.loads(twin["Detail"])
    for event_id in ids:
        env = arrived[event_id]
        assert (env["source"], env["detail-type"], env["detail"]) == (
            source, _DETAIL_TYPE, expected
        ), (
            f"an identical event arrived with source/detail-type/detail "
            f"{(env['source'], env['detail-type'], env['detail'])!r}, expected the entry sent"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
