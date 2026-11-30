"""unassociated-tracker-emits-no-geofence-event-until-associated."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unassociated-tracker-emits-no-geofence-event-until-associated"
GROUP = "geofence-events"
SERVICES = ["events", "location", "sqs"]

# A custom source the rules also match, used only to prove the wiring is live.
_MARKER = "com.example.readiness"

_RING = [[-40.0, -20.0], [-39.0, -20.0], [-39.0, -19.0], [-40.0, -19.0], [-40.0, -20.0]]
_INSIDE = [-39.5, -19.5]
_OUTSIDE = [-37.0, -17.0]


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


def _collect(sqs, url: str, into: list) -> list:
    """Append and delete every event the queue returns on one receive; return the new ones."""
    fresh = []
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages", []):
        if json.loads(msg["Body"])["source"] != "aws.geo":
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            continue
        fresh.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    into.extend(fresh)
    return fresh


def _from(events: list, tracker_arn: str, kind: str) -> list:
    return [
        e for e in events
        if tracker_arn in e.get("resources", []) and e.get("detail", {}).get("EventType") == kind
    ]


def _wait_for(sqs, url, into, tracker_arn, kind, budget_s=180.0) -> float:
    """Seconds until an event of ``kind`` naming ``tracker_arn`` is in ``into``; raise at budget."""
    start = time.monotonic()
    while not _from(into, tracker_arn, kind):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"no {kind} event for the tracker within {budget_s}s: {into!r}")
        _collect(sqs, url, into)
    return time.monotonic() - start


def _make_tracker(ctx, geo, prefix: str, label: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    arn = geo.create_tracker(TrackerName=name, Tags=label)["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda: geo.delete_tracker(TrackerName=name), "ResourceNotFoundException"))
    return name, arn


def _move(geo, tracker: str, device: str, position: list, offset_s: float) -> None:
    stamp = datetime.now(timezone.utc) + timedelta(seconds=offset_s)
    out = geo.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{"DeviceId": device, "SampleTime": stamp, "Position": position}],
    )
    assert out["Errors"] == [], f"position update on {tracker!r} was refused: {out['Errors']!r}"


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
    """Positions sent to a tracker with no geofence collection consumer raise no ENTER or EXIT
    event, while a twin tracker consuming the collection does; once associated, the same
    tracker's crossing is published.
    """
    geo = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = {"sim2real": CHECK}

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-geoassoc-"), tags=label)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    collection = ctx.unique_name("sim2real-xsvc-geoassoc-gc-")
    collection_arn = geo.create_geofence_collection(CollectionName=collection, Tags=label)[
        "CollectionArn"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: geo.delete_geofence_collection(CollectionName=collection),
            "ResourceNotFoundException",
        )
    )
    geo.put_geofence(CollectionName=collection, GeofenceId="depot", Geometry={"Polygon": [_RING]})

    linked, linked_arn = _make_tracker(ctx, geo, "sim2real-xsvc-geoassoc-on-", label)
    loose, loose_arn = _make_tracker(ctx, geo, "sim2real-xsvc-geoassoc-off-", label)
    for name in (linked, loose):
        ctx.on_cleanup(
            _teardown(
                lambda n=name: geo.disassociate_tracker_consumer(
                    TrackerName=n, ConsumerArn=collection_arn
                ),
                "ResourceNotFoundException",
            )
        )
    geo.associate_tracker_consumer(TrackerName=linked, ConsumerArn=collection_arn)

    rule = ctx.unique_name("sim2real-xsvc-geoassoc-rule-")
    pattern = {
        "source": ["aws.geo", _MARKER],
        "detail-type": ["Location Geofence Event"],
        "resources": [linked_arn, loose_arn],
    }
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
    put = events.put_targets(Rule=rule, Targets=[{"Id": "fence-sink", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["fence-sink"]),
                  "ResourceNotFoundException")
    )

    _prime(events, sqs, url, [linked_arn], "Location Geofence Event", {"EventType": "READY"})

    seen: list = []
    device = _settle(
        geo, {linked: linked_arn}, _INSIDE, "van",
        lambda: _collect(sqs, url, seen), lambda: seen, also=[loose],
    )[linked]
    _move(geo, linked, device, _OUTSIDE, 0)
    _move(geo, loose, device, _OUTSIDE, 0)
    exit_s = _wait_for(sqs, url, seen, linked_arn, "EXIT")

    # Hold the unassociated tracker's silence over three times the twin's EXIT latency.
    deadline = time.monotonic() + max(10.0, 3 * exit_s)
    while time.monotonic() < deadline:
        _collect(sqs, url, seen)
    strays = [e for e in seen if loose_arn in e.get("resources", [])]
    assert strays == [], f"{len(strays)} geofence event(s) came from the unassociated tracker: {strays!r}"

    listed = geo.list_tracker_consumers(TrackerName=loose)["ConsumerArns"]
    assert listed == [], f"the unassociated tracker lists {len(listed)} consumer(s)"

    geo.associate_tracker_consumer(TrackerName=loose, ConsumerArn=collection_arn)
    late_device = _settle(
        geo, {loose: loose_arn}, _INSIDE, "truck", lambda: _collect(sqs, url, seen), lambda: seen,
    )[loose]
    late = [e for e in _from(seen, loose_arn, "ENTER") if e["detail"]["DeviceId"] == late_device][0]
    assert late["detail"]["GeofenceId"] == "depot", f"GeofenceId was {late['detail']['GeofenceId']!r}"
    assert set(late["resources"]) == {collection_arn, loose_arn}, (
        f"the associated tracker's event named {len(late['resources'])} resource(s)"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
