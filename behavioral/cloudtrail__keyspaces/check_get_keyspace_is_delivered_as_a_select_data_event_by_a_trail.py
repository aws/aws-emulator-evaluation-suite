"""get-keyspace-is-delivered-as-a-select-data-event-by-a-trail."""

from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-keyspace-is-delivered-as-a-select-data-event-by-a-trail"
GROUP = "eventing"
SERVICES = ["cloudtrail", "keyspaces"]

# A trail delivers log files to its bucket about every 5 minutes; that is an average, not a bound.
_DELIVERY_BUDGET_S = 1200.0
_GONE_BUDGET_S = 240.0
_READ_EVERY_S = 90.0
_MAX_READS = 6
_SOURCE = "cassandra.amazonaws.com"


def _name(ctx, prefix: str) -> str:
    """A keyspace name: letters, digits and underscores only, at most 48 characters."""
    return ctx.unique_name(prefix + "-").replace("-", "_")[:48]


def _wait_keyspace(ks, keyspace: str) -> dict:
    """GetKeyspace once the new keyspace is readable; creation completes asynchronously."""
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            return ks.get_keyspace(keyspaceName=keyspace)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"keyspace not readable {_GONE_BUDGET_S:.0f}s after its create")
        time.sleep(2.0)


def _drop_keyspace(ks, keyspace: str) -> None:
    """Delete the keyspace, then wait until reads say it is gone."""
    try:
        ks.delete_keyspace(keyspaceName=keyspace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            ks.get_keyspace(keyspaceName=keyspace)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"keyspace still readable {_GONE_BUDGET_S:.0f}s after its delete")
        time.sleep(2.0)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every log object and the bucket; a file the trail flushed late is removed too."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2.0 * (attempt + 1))


def _delete_trail(ct, trail_arn: str) -> None:
    try:
        ct.delete_trail(Name=trail_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TrailNotFoundException":
            raise


def _create_trail(ct, trail: str, bucket: str):
    """Create the trail, retrying while the new bucket policy is not yet visible to CloudTrail."""
    for attempt in range(8):
        try:
            return ct.create_trail(
                Name=trail, S3BucketName=bucket, IsMultiRegionTrail=False,
                IncludeGlobalServiceEvents=False,
                TagsList=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientS3BucketPolicyException" or attempt == 7:
                raise
        time.sleep(2.0 * (attempt + 1))
    raise AssertionError("unreachable")


def _delivered(s3, bucket: str, account: str, seen: set[str]) -> list[dict]:
    """Records from the log files that arrived since the last read."""
    records: list[dict] = []
    prefix = f"AWSLogs/{account}/CloudTrail/"
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key in seen or not key.endswith(".json.gz"):
                continue
            seen.add(key)
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            records.extend(json.loads(gzip.decompress(body)).get("Records", []))
    return records


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A trail selecting Cassandra table Select data events delivers a GetKeyspace call as a
    read-only data event named Select.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    ks, ct, s3 = ctx.client("keyspaces"), ctx.client("cloudtrail"), ctx.client("s3")
    keyspace = _name(ctx, "sim2real_xsvc_ctsel")
    bucket = ctx.unique_name("sim2real-xsvc-ctsel-").lower()[:63]
    trail = ctx.unique_name("sim2real-xsvc-ctsel-")[:128]

    created = ks.create_keyspace(
        keyspaceName=keyspace, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda: _drop_keyspace(ks, keyspace))
    _wait_keyspace(ks, keyspace)
    partition = created["resourceArn"].split(":")[1]
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailReadsAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:{partition}:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
            },
            {
                "Sid": "TrailWritesLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceArn": trail_arn,
                    }
                },
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    made = _create_trail(ct, trail, bucket)
    ctx.on_cleanup(lambda: _delete_trail(ct, trail_arn))
    assert made["TrailARN"] == trail_arn, f"the trail ARN was {made['TrailARN']!r}"
    ct.put_event_selectors(
        TrailName=trail_arn,
        AdvancedEventSelectors=[{
            "Name": "cassandra-table-selects",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::Cassandra::Table"]},
                {"Field": "eventName", "Equals": ["Select"]},
            ],
        }],
    )
    ct.start_logging(Name=trail_arn)
    status = ct.get_trail_status(Name=trail_arn)
    assert status["IsLogging"] is True, f"the trail is not logging: {status.get('IsLogging')!r}"

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget_s = max(60.0, min(_DELIVERY_BUDGET_S, left - 300.0))
    deadline = time.monotonic() + budget_s
    read_ids: list[str] = []
    next_read = time.monotonic()
    seen_keys: set[str] = set()
    matched: list[dict] = []
    pause = 2.0
    while not matched:
        # A read is repeated while none is delivered: the trail's selectors take effect shortly
        # after logging starts, so the first read may precede them.
        if len(read_ids) < _MAX_READS and time.monotonic() >= next_read:
            got = ks.get_keyspace(keyspaceName=keyspace)
            assert got["keyspaceName"] == keyspace, f"GetKeyspace read {got['keyspaceName']!r}"
            read_ids.append(got["ResponseMetadata"]["RequestId"])
            next_read = time.monotonic() + _READ_EVERY_S
        matched = [
            r for r in _delivered(s3, bucket, ctx.account, seen_keys)
            if r.get("requestID") in read_ids
        ]
        if matched:
            break
        assert time.monotonic() < deadline, (
            f"after {budget_s:.0f}s and {len(read_ids)} GetKeyspace call(s) the trail delivered "
            f"{len(seen_keys)} log file(s) and none held a read's event"
        )
        # poll-interval: a trail writes a log file about every 5 minutes; backing off keeps the
        # bucket listing to a few dozen calls.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    for record in matched:
        assert record["eventName"] == "Select", (
            f"GetKeyspace was delivered as {record['eventName']!r}, expected 'Select'"
        )
        assert record["eventSource"] == _SOURCE, f"source {record['eventSource']!r}"
        assert record.get("eventCategory") == "Data", (
            f"eventCategory was {record.get('eventCategory')!r}, expected 'Data'"
        )
        assert record.get("managementEvent") is False, (
            f"managementEvent was {record.get('managementEvent')!r} on a data event"
        )
        assert record["readOnly"] is True, "the Select data event was not read-only"
        assert record.get("errorCode") is None, f"the read logged {record.get('errorCode')!r}"
        assert record.get("recipientAccountId") == ctx.account, (
            "the data event was delivered for another account"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
