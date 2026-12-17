"""event-history-marks-delete-trail-as-write-and-get-trail-as-read."""

from __future__ import annotations

import datetime
import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "event-history-marks-delete-trail-as-write-and-get-trail-as-read"
GROUP = "event-history"
SERVICES = ["cloudtrail"]

# Event history can take several minutes to show a new management event.
_HISTORY_WAIT_S = 600.0
_MAX_PAGES = 20


def _teardown(undo, *not_found: str):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) a refused call answers; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _wait_cap(ctx) -> float:
    left = ctx.time_left()
    return _HISTORY_WAIT_S if left is None else max(5.0, min(_HISTORY_WAIT_S, left - 30.0))


def _records_naming(ct, event_name: str, trail: str, since) -> list[tuple[dict, dict]]:
    """(LookupEvents entry, parsed record) for each event_name call whose request named ``trail``."""
    found = []
    kwargs = {
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
        "StartTime": since,
    }
    for _ in range(_MAX_PAGES):
        page = ct.lookup_events(**kwargs)
        for entry in page.get("Events", []):
            record = json.loads(entry["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("name") == trail:
                found.append((entry, record))
        token = page.get("NextToken")
        if not token:
            break
        kwargs["NextToken"] = token
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Event history records this run's DeleteTrail with readOnly false and its GetTrail calls,
    the one refused after the delete included, with readOnly true.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ctro-")
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    bucket = ctx.unique_name("sim2real-ctro-").lower()
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    only_this_trail = {"aws:SourceArn": trail_arn}
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:GetBucketAcl",
                        "Resource": f"arn:aws:s3:::{bucket}",
                        "Condition": {"StringEquals": only_this_trail},
                    },
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:PutObject",
                        "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                        "Condition": {
                            "StringEquals": {
                                **only_this_trail,
                                "s3:x-amz-acl": "bucket-owner-full-control",
                            }
                        },
                    },
                ],
            }
        ),
    )

    ct.create_trail(Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))

    read = ct.get_trail(Name=trail)["Trail"]
    assert read["TrailARN"] == trail_arn, f"GetTrail answered TrailARN {read['TrailARN']!r}"
    ct.delete_trail(Name=trail)
    code, message = _refusal(lambda: ct.get_trail(Name=trail))
    assert code == "TrailNotFoundException", f"GetTrail after DeleteTrail was refused with {code!r}"
    assert message.startswith(f"Unknown trail: {trail} ") and message.endswith(
        f" for the user: {ctx.account}"
    ), (
        f"GetTrail after DeleteTrail was refused with message {message!r}"
    )

    deadline = time.monotonic() + _wait_cap(ctx)
    pause = 2.0
    deletes: list = []
    reads: list = []
    while True:
        if not deletes:
            deletes = _records_naming(ct, "DeleteTrail", trail, since)
        if len(reads) < 2:
            reads = _records_naming(ct, "GetTrail", trail, since)
        if deletes and len(reads) >= 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history showed {len(deletes)} DeleteTrail and {len(reads)} GetTrail "
                f"record(s) for this run's trail before the wait ended; expected 1 and 2"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    assert len(deletes) == 1, f"expected one DeleteTrail record for the trail, got {len(deletes)}"
    entry, record = deletes[0]
    assert record["readOnly"] is False, f"DeleteTrail record carries readOnly {record['readOnly']!r}"
    assert entry["ReadOnly"] == "false", f"LookupEvents lists DeleteTrail ReadOnly {entry['ReadOnly']!r}"
    assert record["eventSource"] == "cloudtrail.amazonaws.com", f"eventSource {record['eventSource']!r}"
    assert record["managementEvent"] is True and record["eventCategory"] == "Management", (
        f"DeleteTrail record is not a management event: {record.get('managementEvent')!r}, "
        f"{record.get('eventCategory')!r}"
    )
    assert "errorCode" not in record, f"the successful DeleteTrail recorded error {record['errorCode']!r}"
    assert record["recipientAccountId"] == ctx.account and record["awsRegion"] == ctx.region, (
        "DeleteTrail record names a different account or region than the call was made in"
    )

    assert len(reads) == 2, f"expected two GetTrail records for the trail, got {len(reads)}"
    flags = sorted((e["ReadOnly"], r["readOnly"]) for e, r in reads)
    assert flags == [("true", True), ("true", True)], f"GetTrail records carry readOnly {flags!r}"
    outcomes = sorted(r.get("errorCode", "") for _, r in reads)
    assert outcomes == ["", "TrailNotFoundException"], (
        f"GetTrail records carry error codes {outcomes!r}, expected one success and one refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
