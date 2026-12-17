"""events-null-matcher-on-a-leaf-inside-an-array-of-objects-delivers-when-any-element-holds-null."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-null-matcher-on-a-leaf-inside-an-array-of-objects-delivers-when-any-element-holds-null"
GROUP = "event-pattern-delivery"
SERVICES = ["events", "sqs"]

_DETAIL_TYPE = "Invoice Lines Priced"
# detail.lines is a list of objects; the matcher names the leaf every object may carry.
_MATCHER = {"lines": {"discount": [None]}}
_DETAILS = {
    "second-of-two-null": {"lines": [{"discount": 5}, {"discount": None}]},
    "only-element-null": {"lines": [{"discount": None}]},
    "null-beside-absent": {"lines": [{"sku": "a-1"}, {"discount": None}]},
    "none-null": {"lines": [{"discount": 5}, {"discount": "null"}]},
    "leaf-absent-everywhere": {"lines": [{"sku": "a-1"}, {}]},
    "empty-list": {"lines": []},
    "false-and-zero": {"lines": [{"discount": False}, {"discount": 0}]},
}
_EXPECTED = {"second-of-two-null", "only-element-null", "null-beside-absent"}
_QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _undo(call, *gone: str):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def run_it() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _receive(sqs, url: str) -> list[dict]:
    """One short poll of the queue; deletes and returns the event envelopes it read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A [null] matcher on a leaf of the objects in a list delivers an event when any one object holds
    null there, whatever its siblings hold; a list with no null leaf, an empty list, false or 0 does not.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-patterns-null-values.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-patterns-arrays.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real-xsvc-src-")
    bus = ctx.unique_name("sim2real-xsvc-bus-")
    rule = ctx.unique_name("sim2real-xsvc-rule-")
    queue = ctx.unique_name("sim2real-xsvc-q-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url), _QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    pattern = {"source": [source], "detail-type": [_DETAIL_TYPE], "detail": _MATCHER}
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_undo(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                         "ResourceNotFoundException"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "lines", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"
    ctx.on_cleanup(_undo(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["lines"]),
                         "ResourceNotFoundException"))

    entries = [
        {"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
         "Detail": json.dumps({"case": case, **detail})}
        for case, detail in _DETAILS.items()
    ]
    seen: dict[str, dict] = {}
    sends = 0
    last_send = 0.0
    deadline = time.monotonic() + 180
    # A rule just written can miss the first events sent to it, so the batch is re-sent a few times
    # until every expected event has arrived.
    while not _EXPECTED <= set(seen):
        if sends < 5 and (sends == 0 or time.monotonic() - last_send > 30):
            out = events.put_events(Entries=entries)
            assert out["FailedEntryCount"] == 0, f"PutEvents refused entries: {out['Entries']!r}"
            sends += 1
            last_send = time.monotonic()
        for env in _receive(sqs, url):
            seen[env["detail"]["case"]] = env
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {sends} sends only {sorted(seen)!r} arrived; expected {sorted(_EXPECTED)!r}"
            )
    latency = time.monotonic() - last_send

    # Hold the queue open for three times the measured delivery latency, so a late copy of an
    # event the matcher must withhold is still caught.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        for env in _receive(sqs, url):
            seen[env["detail"]["case"]] = env

    assert set(seen) == _EXPECTED, (
        f"the [null] matcher delivered {sorted(seen)!r}; expected exactly {sorted(_EXPECTED)!r}"
    )
    for case in sorted(_EXPECTED):
        env = seen[case]
        assert env["detail"] == {"case": case, **_DETAILS[case]}, (
            f"{case}: the delivered detail differs from what was put: {env['detail']!r}"
        )
        assert (env["source"], env["detail-type"]) == (source, _DETAIL_TYPE), (
            f"{case}: delivered under source/detail-type {env['source']!r}/{env['detail-type']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
