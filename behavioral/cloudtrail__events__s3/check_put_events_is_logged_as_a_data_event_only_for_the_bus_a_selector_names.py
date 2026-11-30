"""put-events-is-logged-as-a-data-event-only-for-the-bus-a-selector-names."""
from __future__ import annotations

import gzip
import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-is-logged-as-a-data-event-only-for-the-bus-a-selector-names"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "events", "s3"]

_DELIVERY_BUDGET_S = 1500.0
_PROPAGATION_TRIES = 8
_RESEND_EVERY_S = 60.0


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object, then the bucket; a late log file is removed on the next round."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(5.0 * (attempt + 1))


def _remove_trail(ct, name: str) -> None:
    for call in (ct.stop_logging, ct.delete_trail):
        try:
            call(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TrailNotFoundException":
                raise


def _create_trail(ct, **kw) -> dict:
    """CreateTrail, retried while the new bucket policy is not yet visible to CloudTrail."""
    for attempt in range(_PROPAGATION_TRIES):
        try:
            return ct.create_trail(**kw)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InsufficientS3BucketPolicyException" or attempt == _PROPAGATION_TRIES - 1:
                raise
        time.sleep(2.0 * (attempt + 1))
    raise AssertionError("unreachable")


def _read_new_logs(s3, bucket: str, read: dict) -> None:
    """Add the records of each log file not read yet to ``read``, keyed by object key."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="AWSLogs/"):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key in read or not key.endswith(".json.gz"):
                continue
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            read[key] = json.loads(gzip.decompress(body)).get("Records", [])


def _names_bus(record: dict, arn: str) -> bool:
    return any(r.get("ARN") == arn for r in record.get("resources") or [])


def _event_time(record: dict) -> float:
    stamp = datetime.strptime(record["eventTime"], "%Y-%m-%dT%H:%M:%SZ")
    return stamp.replace(tzinfo=timezone.utc).timestamp()


def _selector(arns: list) -> list:
    return [
        {
            "Name": "named buses only",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::Events::EventBus"]},
                {"Field": "resources.ARN", "Equals": arns},
            ],
        }
    ]


def _send(events, bus: str, marker: str) -> None:
    entry = {
        "Source": "sim2real.audit",
        "DetailType": "audit probe",
        "Detail": json.dumps({"marker": marker}),
        "EventBusName": bus,
    }
    out = events.put_events(Entries=[entry])
    assert out["FailedEntryCount"] == 0, f"PutEvents to {bus!r} failed: {out['Entries']!r}"


@tags(
    "axis:negative-delivery", "cap:c7", "concern:eventing", "concern:data-plane", "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A trail whose advanced selector names one bus logs PutEvents to that bus as a data event
    under AWS::Events::EventBus and not PutEvents to a second bus sent alongside; once the selector
    also names the second bus, its PutEvents calls are logged too.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html
    """
    ct = ctx.client("cloudtrail")
    events = ctx.client("events")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-dataev-").lower()
    trail = ctx.unique_name("sim2real-xsvc-dataev-trail-")
    logged_bus = ctx.unique_name("sim2real-xsvc-logged-")
    quiet_bus = ctx.unique_name("sim2real-xsvc-quiet-")
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    condition = {"StringEquals": {"aws:SourceArn": trail_arn}}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailAclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": condition,
            },
            {
                "Sid": "TrailWrite",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {
                        "aws:SourceArn": trail_arn,
                        "s3:x-amz-acl": "bucket-owner-full-control",
                    }
                },
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    logged_arn = events.create_event_bus(
        Name=logged_bus, Tags=[{"Key": "sim2real", "Value": "data-events"}]
    )["EventBusArn"]
    ctx.on_cleanup(
        _gone_ok(lambda n=logged_bus: events.delete_event_bus(Name=n), "ResourceNotFoundException")
    )
    quiet_arn = events.create_event_bus(
        Name=quiet_bus, Tags=[{"Key": "sim2real", "Value": "data-events"}]
    )["EventBusArn"]
    ctx.on_cleanup(
        _gone_ok(lambda n=quiet_bus: events.delete_event_bus(Name=n), "ResourceNotFoundException")
    )

    _create_trail(
        ct,
        Name=trail,
        S3BucketName=bucket,
        IsMultiRegionTrail=False,
        IncludeGlobalServiceEvents=False,
        TagsList=[{"Key": "sim2real", "Value": "data-events"}],
    )
    ctx.on_cleanup(lambda n=trail: _remove_trail(ct, n))
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=_selector([logged_arn]))
    ct.start_logging(Name=trail)
    status = ct.get_trail_status(Name=trail)
    assert status["IsLogging"] is True, f"trail IsLogging is {status['IsLogging']!r} after start"

    budget = _DELIVERY_BUDGET_S
    left = ctx.time_left()
    if left is not None:
        budget = min(budget, left - 120.0)
    deadline = time.monotonic() + budget
    marker = ctx.unique_name("m-")
    read: dict = {}

    def poll(sends: tuple, done, what: str) -> list:
        """Resend to ``sends`` each minute and read new log files until ``done(records)``."""
        nonlocal last_send
        pause = 2.0
        while True:
            if time.monotonic() - last_send >= _RESEND_EVERY_S:
                for bus in sends:
                    _send(events, bus, marker)
                sent_at.setdefault(sends, []).append(time.time())
                last_send = time.monotonic()
            _read_new_logs(s3, bucket, read)
            records = [
                r for recs in read.values() for r in recs if r.get("eventName") == "PutEvents"
            ]
            if done(records):
                return records
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"no PutEvents data event for {what} reached the trail bucket within "
                    f"{budget:.0f}s; {len(records)} PutEvents record(s) seen"
                )
            # poll-interval: a trail delivers log files about every five minutes
            time.sleep(pause)
            pause = min(pause * 1.5, 20.0)

    last_send = 0.0
    sent_at: dict = {}
    # A selector takes effect some time after it is put; both buses get a fresh event each minute
    # until the selected one is logged, so the omitted bus was sent to while the selector applied.
    records = poll(
        (logged_bus, quiet_bus),
        lambda recs: any(_names_bus(r, logged_arn) for r in recs),
        "the selected bus",
    )
    record = next(r for r in records if _names_bus(r, logged_arn))
    assert record.get("eventSource") == "events.amazonaws.com", (
        f"data event eventSource {record.get('eventSource')!r}, expected 'events.amazonaws.com'"
    )
    assert record.get("eventCategory") == "Data", (
        f"data event eventCategory {record.get('eventCategory')!r}, expected 'Data'"
    )
    assert record.get("managementEvent") is False, (
        f"data event managementEvent {record.get('managementEvent')!r}, expected False"
    )
    types = sorted({r.get("type") for r in record.get("resources") or []})
    assert "AWS::Events::EventBus" in types, f"data event resource types {types!r}"
    assert record.get("recipientAccountId") == ctx.account, "data event names another recipient"

    # Widen the selector to the omitted bus and demand its events; the log files read until then
    # cover every earlier delivery, so a late record for the omitted bus is still seen.
    last_quiet = sent_at[(logged_bus, quiet_bus)][-1]
    ct.put_event_selectors(
        TrailName=trail, AdvancedEventSelectors=_selector([logged_arn, quiet_arn])
    )
    widened = ct.get_event_selectors(TrailName=trail)["AdvancedEventSelectors"]
    named = sorted(
        arn
        for sel in widened
        for field in sel["FieldSelectors"]
        if field["Field"] == "resources.ARN"
        for arn in field.get("Equals", [])
    )
    assert named == sorted([logged_arn, quiet_arn]), "widened selector does not name both buses"
    records = poll(
        (quiet_bus,),
        lambda recs: any(
            _names_bus(r, quiet_arn) and _event_time(r) > last_quiet + _RESEND_EVERY_S / 2
            for r in recs
        ),
        "the bus once the selector names it",
    )
    first_widened = sent_at[(quiet_bus,)][0]
    split = (last_quiet + first_widened) / 2
    early = [r for r in records if _names_bus(r, quiet_arn) and _event_time(r) < split]
    assert early == [], (
        f"{len(early)} PutEvents data event(s) were logged for the bus while the selector omitted it"
    )
    others = [
        r for r in records if not (_names_bus(r, logged_arn) or _names_bus(r, quiet_arn))
    ]
    assert others == [], f"{len(others)} PutEvents record(s) logged that name no selected bus"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
