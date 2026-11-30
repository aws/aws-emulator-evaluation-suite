"""out-of-range-latitude-update-rejected-and-emits-no-event."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "out-of-range-latitude-update-rejected-and-emits-no-event"
GROUP = "position-events"
SERVICES = ["events", "location"]

# Latitude at its documented bound, and one half-degree past it.
_AT_POLE = [12.0, 90.0]
_PAST_POLE = [12.0, 90.5]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn) -> tuple[str, str]:
    """(code, message) that ``fn`` raises; an unexpected success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _events_for(sqs, url: str, store: dict, devices: set) -> list:
    """Drain one receive into ``store`` (by event id) and return the envelopes naming ``devices``."""
    for msg in sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1
    ).get("Messages", []):
        env = json.loads(msg["Body"])
        store[env["id"]] = env
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return [e for e in store.values() if e["detail"].get("DeviceId") in devices]


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """What ``observe()`` returns at the end of ``max(floor_s, factor * latency_s)`` seconds of polling."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    while True:
        seen = observe()
        if seen or time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """In one batch a latitude past 90 degrees is refused per entry and emits no position event,
    while its neighbour at exactly 90 degrees is stored and delivered as an UPDATE event.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_BatchUpdateDevicePosition.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    tracker = ctx.unique_name("sim2real-xsvc-poletrk-")
    loc.create_tracker(TrackerName=tracker, EventBridgeEnabled=True, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-polerule-")
    rule_arn = events.put_rule(
        Name=rule, State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
        EventPattern=json.dumps({"source": ["aws.geo"], "detail": {"TrackerName": [tracker]}}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-poleq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": q_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    wired = events.put_targets(Rule=rule, Targets=[{"Id": "poleq", "Arn": q_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["poleq"]),
                             "ResourceNotFoundException"))
    assert wired["FailedEntryCount"] == 0, f"PutTargets refused the queue: {wired['FailedEntries']!r}"

    # A new rule can take a moment to start matching, so each attempt sends a new pair in one
    # batch; the at-limit entry's first delivery is the barrier for every refused one.
    store: dict = {}
    beyonds: set = set()
    latency = None
    for _ in range(6):
        edge = ctx.unique_name("buoy-edge-")
        beyond = ctx.unique_name("buoy-beyond-")
        beyonds.add(beyond)
        now = datetime.now(timezone.utc)
        sent_at = time.monotonic()
        result = loc.batch_update_device_position(TrackerName=tracker, Updates=[
            {"DeviceId": edge, "SampleTime": now, "Position": _AT_POLE},
            {"DeviceId": beyond, "SampleTime": now, "Position": _PAST_POLE},
        ])
        refused = result["Errors"]
        assert [e["DeviceId"] == beyond for e in refused] == [True], (
            f"expected one refusal, for the past-the-pole entry; got {refused!r}"
        )
        got = (refused[0]["Error"]["Code"], refused[0]["Error"]["Message"])
        assert got == ("ValidationError", "latitude must be between -90 and 90 degrees"), (
            f"the refusal was {got!r}"
        )
        while latency is None and time.monotonic() - sent_at < 30.0:
            accepted = _events_for(sqs, url, store, {edge})
            if accepted:
                latency = time.monotonic() - sent_at
        if latency is not None:
            break
    assert latency is not None, "the at-limit entry's UPDATE event never arrived"
    assert accepted[0]["detail"]["Position"] == _AT_POLE, (
        f"the delivered position was {accepted[0]['detail']['Position']!r}"
    )
    leaked = _absent_for(lambda: _events_for(sqs, url, store, beyonds), latency)
    assert leaked == [], f"the refused entry produced {len(leaked)} event(s): {leaked!r}"

    code, message = _error_of(lambda: loc.get_device_position(TrackerName=tracker, DeviceId=beyond))
    assert (code, message) == ("ResourceNotFoundException", "records not found for given deviceId"), (
        f"reading the refused device gave {(code, message)!r}"
    )
    kept = loc.get_device_position(TrackerName=tracker, DeviceId=edge)
    assert kept["Position"] == _AT_POLE, f"the accepted device's stored position was {kept['Position']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
