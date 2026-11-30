"""distance-filtered-tracker-ignores-short-move-across-fence-edge."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distance-filtered-tracker-ignores-short-move-across-fence-edge"
GROUP = "geofence-events"
SERVICES = ["events", "location", "sqs"]

# A custom source the rules also match, used only to prove the wiring is live.
_MARKER = "com.example.readiness"

# The fence's east edge is longitude -60.0 at the equator, where 0.0001 degree is about 11 m.
_RING = [[-60.01, 0.0], [-60.0, 0.0], [-60.0, 0.01], [-60.01, 0.01], [-60.01, 0.0]]
_INSIDE = [-60.0001, 0.005]
_JUST_OUT = [-59.9999, 0.005]
_FAR_OUT = [-59.995, 0.005]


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


def _prime(events, sqs, url: str, resources: list, detail_type: str, detail: dict) -> None:
    """Resend a marker event the rule also matches until the queue holds it, so the rule and the
    queue policy are in effect before any device moves; events published earlier are not replayed.
    """
    marker = uuid.uuid4().hex
    for _ in range(10):
        sent = events.put_events(Entries=[{
            "Source": _MARKER, "DetailType": detail_type, "Resources": resources,
            "Detail": json.dumps(dict(detail, Marker=marker)),
        }])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
            arrived = False
            for msg in got.get("Messages", []):
                arrived = arrived or json.loads(msg["Body"])["detail"].get("Marker") == marker
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if arrived:
                return
    raise AssertionError("the rule never delivered its marker event to the queue")


def _receive(sqs, url: str, into: list) -> None:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages", []):
        if json.loads(msg["Body"])["source"] != "aws.geo":
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            continue
        into.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _of(seen: list, tracker_arn: str, kind: str) -> list:
    return [e for e in seen if tracker_arn in e["resources"] and e["detail"]["EventType"] == kind]


def _await(sqs, url, seen, tracker_arn, kind, budget_s=180.0) -> float:
    """Seconds until a ``kind`` event naming ``tracker_arn`` arrives; raise at the budget."""
    start = time.monotonic()
    while not _of(seen, tracker_arn, kind):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"no {kind} event for the tracker within {budget_s}s: {seen!r}")
        _receive(sqs, url, seen)
    return time.monotonic() - start


def _send(geo, tracker: str, device: str, position: list) -> None:
    out = geo.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{
            "DeviceId": device,
            "SampleTime": datetime.now(timezone.utc),
            "Position": position,
        }],
    )
    assert out["Errors"] == [], f"update on {tracker!r} was refused: {out['Errors']!r}"


def _settle(geo, trackers: dict, position: list, tag: str, drain, arrived, also=()) -> dict:
    """Report a fresh device at ``position`` to each tracker every 15 s, at most 10 times, until
    every tracker's ENTER has arrived, sending the same to ``also``; return each one's device.
    """
    found: dict = {}
    for attempt in range(10):
        device = f"{tag}-{attempt}"
        for name in [n for n in trackers if n not in found] + list(also):
            out = geo.batch_update_device_position(
                TrackerName=name,
                Updates=[{"DeviceId": device, "SampleTime": datetime.now(timezone.utc)
                          - timedelta(seconds=1), "Position": position}],
            )
            assert out["Errors"] == [], f"update on {name!r} was refused: {out['Errors']!r}"
        start = time.monotonic()
        while time.monotonic() - start < 15 and len(found) < len(trackers):
            drain()
            for event in arrived():
                for name, arn in trackers.items():
                    if (name not in found and arn in event["resources"]
                            and event["detail"]["EventType"] == "ENTER"):
                        found[name] = event["detail"]["DeviceId"]
        if len(found) == len(trackers):
            return found
    raise AssertionError(f"ENTER arrived for {sorted(found)!r} of {sorted(trackers)!r} trackers")


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A DistanceBased tracker ignores a move under 30 m, so a short hop across a fence edge raises
    no EXIT while a TimeBased twin's identical hop does; a longer move then raises the EXIT.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_CreateTracker.html
    """
    geo = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = {"sim2real": CHECK}

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-geodist-"), tags=label)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    collection = ctx.unique_name("sim2real-xsvc-geodist-gc-")
    collection_arn = geo.create_geofence_collection(CollectionName=collection, Tags=label)[
        "CollectionArn"
    ]
    ctx.on_cleanup(
        _teardown(lambda: geo.delete_geofence_collection(CollectionName=collection),
                  "ResourceNotFoundException")
    )
    geo.put_geofence(CollectionName=collection, GeofenceId="pad", Geometry={"Polygon": [_RING]})

    trackers = {}
    for filtering in ("DistanceBased", "TimeBased"):
        name = ctx.unique_name(f"sim2real-xsvc-geodist-{filtering[:4].lower()}-")
        arn = geo.create_tracker(TrackerName=name, PositionFiltering=filtering, Tags=label)["TrackerArn"]
        ctx.on_cleanup(
            _teardown(lambda n=name: geo.delete_tracker(TrackerName=n), "ResourceNotFoundException")
        )
        geo.associate_tracker_consumer(TrackerName=name, ConsumerArn=collection_arn)
        ctx.on_cleanup(
            _teardown(
                lambda n=name: geo.disassociate_tracker_consumer(
                    TrackerName=n, ConsumerArn=collection_arn
                ),
                "ResourceNotFoundException",
            )
        )
        trackers[filtering] = (name, arn)
    dist, dist_arn = trackers["DistanceBased"]
    timed, timed_arn = trackers["TimeBased"]
    read = geo.describe_tracker(TrackerName=dist)["PositionFiltering"]
    assert read == "DistanceBased", f"the distance tracker reads PositionFiltering={read!r}"

    rule = ctx.unique_name("sim2real-xsvc-geodist-rule-")
    pattern = {"source": ["aws.geo", _MARKER], "detail-type": ["Location Geofence Event"],
               "resources": [dist_arn, timed_arn]}
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }],
        })},
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "edge-sink", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["edge-sink"]),
                  "ResourceNotFoundException")
    )

    _prime(events, sqs, url, [dist_arn], "Location Geofence Event", {"EventType": "READY"})

    seen: list = []
    drones = _settle(
        geo, {dist: dist_arn, timed: timed_arn}, _INSIDE, "drone",
        lambda: _receive(sqs, url, seen), lambda: seen,
    )

    for name in (dist, timed):
        _send(geo, name, drones[name], _JUST_OUT)
    latency = _await(sqs, url, seen, timed_arn, "EXIT")
    # Hold the distance tracker for three times the twin's EXIT latency before judging it.
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        _receive(sqs, url, seen)
    early = _of(seen, dist_arn, "EXIT")
    assert early == [], f"a 22 m hop across the edge raised {len(early)} EXIT(s) on DistanceBased: {early!r}"

    _send(geo, dist, drones[dist], _FAR_OUT)
    _await(sqs, url, seen, dist_arn, "EXIT")
    exit_event = _of(seen, dist_arn, "EXIT")[0]
    assert exit_event["detail"]["Position"] == _FAR_OUT, (
        f"the DistanceBased EXIT carried {exit_event['detail']['Position']!r}, expected {_FAR_OUT!r}"
    )
    assert exit_event["detail"]["GeofenceId"] == "pad", (
        f"GeofenceId was {exit_event['detail']['GeofenceId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
