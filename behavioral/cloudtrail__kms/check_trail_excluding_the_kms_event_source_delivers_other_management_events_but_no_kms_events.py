"""trail-excluding-the-kms-event-source-delivers-other-management-events-but-no-kms-events."""

from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-excluding-the-kms-event-source-delivers-other-management-events-but-no-kms-events"
GROUP = "eventing"
SERVICES = ["cloudtrail", "kms"]

# A trail delivers a log file about every five minutes; AWS states no upper bound.
_DELIVERY_BUDGET_S = 1500.0

_MANAGEMENT = {"Field": "eventCategory", "Equals": ["Management"]}
_NOT_KMS = {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(0.0, min(wanted, left - 30.0))


def _drop_bucket(s3, name: str) -> None:
    """Empty and delete ``name``; a log file a stopping trail still writes is emptied again."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        try:
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _bucket(ctx, s3, name: str, trail_prefix: str) -> None:
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=name: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    trails = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail_prefix}*"
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailsReadAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{name}",
                "Condition": {"StringLike": {"aws:SourceArn": trails}},
            },
            {
                "Sid": "TrailsWriteLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{name}/*/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"},
                    "StringLike": {"aws:SourceArn": trails},
                },
            },
        ],
    }))


def _trail(ctx, ct, name: str, bucket: str, selectors: list) -> None:
    ct.create_trail(Name=name, S3BucketName=bucket, S3KeyPrefix=name,
                    TagsList=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(_teardown(lambda t=name: ct.delete_trail(Name=t), "TrailNotFoundException"))
    ct.put_event_selectors(TrailName=name, AdvancedEventSelectors=selectors)
    ct.start_logging(Name=name)


class _Delivered:
    """Every record a trail has delivered under its key prefix, read once per log file."""

    def __init__(self, s3, bucket: str, prefix: str):
        self.s3, self.bucket, self.prefix = s3, bucket, prefix
        self.read: set = set()
        self.records: list = []

    def refresh(self) -> list:
        for page in self.s3.get_paginator("list_objects_v2").paginate(
            Bucket=self.bucket, Prefix=self.prefix
        ):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key in self.read or not key.endswith(".json.gz"):
                    continue
                raw = self.s3.get_object(Bucket=self.bucket, Key=key)["Body"].read()
                self.records.extend(json.loads(gzip.decompress(raw))["Records"])
                self.read.add(key)
        return self.records

    def request_ids(self) -> set:
        return {r.get("requestID") for r in self.records}


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A trail whose advanced selector excludes eventSource kms.amazonaws.com delivers the same
    S3 management event as a twin trail logging all management events, but none of KMS's.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html
    """
    ct = ctx.client("cloudtrail")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    prefix = ctx.unique_name("sim2real-xsvc-ctex-")
    bucket = prefix
    control, excluding = f"{prefix}-all", f"{prefix}-nokms"
    _bucket(ctx, s3, bucket, prefix)

    _trail(ctx, ct, control, bucket, [
        {"Name": "all management events", "FieldSelectors": [_MANAGEMENT]},
    ])
    _trail(ctx, ct, excluding, bucket, [
        {"Name": "management events but KMS", "FieldSelectors": [_MANAGEMENT, _NOT_KMS]},
    ])
    stored = ct.get_event_selectors(TrailName=excluding)["AdvancedEventSelectors"]
    fields = {f["Field"]: f for f in stored[0]["FieldSelectors"]} if len(stored) == 1 else {}
    assert fields.get("eventSource", {}).get("NotEquals") == ["kms.amazonaws.com"], (
        f"the excluding trail does not hold the eventSource exclusion: {stored!r}"
    )
    for name in (control, excluding):
        status = ct.get_trail_status(Name=name)
        assert status["IsLogging"] is True, f"trail {name} is not logging after StartLogging"

    # Each round makes one KMS call, then one S3 call. A trail starts capturing shortly after
    # StartLogging, so rounds repeat until the control trail shows a round's KMS call and the
    # excluding trail shows a round's S3 call.
    rounds: list = []
    fences: list = []

    def call_round() -> None:
        kms_id = kms.list_aliases(Limit=1)["ResponseMetadata"]["RequestId"]
        s3_id = s3.get_bucket_tagging(Bucket=bucket)["ResponseMetadata"]["RequestId"]
        rounds.append((kms_id, s3_id))

    def call_fence() -> None:
        fences.append(s3.get_bucket_tagging(Bucket=bucket)["ResponseMetadata"]["RequestId"])

    def logged_round():
        logged_all, logged_nokms = seen_all.request_ids(), seen_nokms.request_ids()
        kms_ids = [k for k, _ in rounds if k in logged_all]
        s3_ids = [s for _, s in rounds if s in logged_nokms]
        return (kms_ids[0], s3_ids[0]) if kms_ids and s3_ids else None

    def logged_fence():
        logged_nokms = seen_nokms.request_ids()
        return next((f for f in fences if f in logged_nokms), None)

    def poll(call, limit: int, done, what: str):
        """Make ``call`` every two minutes, at most ``limit`` times, until ``done()`` holds."""
        pause, next_call, made = 2.0, 0.0, 0
        while True:
            if made < limit and time.monotonic() >= next_call:
                call()
                made += 1
                next_call = time.monotonic() + 120.0
            seen_all.refresh()
            seen_nokms.refresh()
            found = done()
            if found:
                return found
            if time.monotonic() + pause > deadline:
                raise AssertionError(
                    f"within {budget:.0f}s {what}: the all-events trail delivered "
                    f"{sum(k in seen_all.request_ids() for k, _ in rounds)} of {len(rounds)} "
                    f"KMS call(s); the excluding trail delivered "
                    f"{sum(s in seen_nokms.request_ids() for _, s in rounds)} of {len(rounds)} "
                    f"round S3 call(s) and {sum(f in seen_nokms.request_ids() for f in fences)}"
                    f" of {len(fences)} later S3 call(s)"
                )
            time.sleep(pause)
            pause = min(pause * 2, 60.0)

    seen_all = _Delivered(s3, bucket, f"{control}/AWSLogs/{ctx.account}/CloudTrail/")
    seen_nokms = _Delivered(s3, bucket, f"{excluding}/AWSLogs/{ctx.account}/CloudTrail/")
    budget = _wait_budget(ctx, _DELIVERY_BUDGET_S)
    deadline = time.monotonic() + budget
    kms_request, s3_request = poll(call_round, 6, logged_round, "no round was delivered")
    # An S3 call made only once the control trail has delivered the KMS call fences the
    # excluding trail: once it shows that later call, its delivery is past the KMS call.
    fence_request = poll(call_fence, 4, logged_fence, "the later S3 call was not delivered")
    seen_nokms.refresh()

    kms_record = next(r for r in seen_all.records if r.get("requestID") == kms_request)
    assert (kms_record["eventSource"], kms_record["eventName"]) == (
        "kms.amazonaws.com", "ListAliases"
    ), f"the control trail logged the KMS call as {kms_record['eventSource']!r} " \
       f"{kms_record['eventName']!r}"
    s3_record = next(r for r in seen_nokms.records if r.get("requestID") == s3_request)
    assert (s3_record["eventSource"], s3_record["eventName"]) == (
        "s3.amazonaws.com", "GetBucketTagging"
    ), f"the excluding trail logged the S3 call as {s3_record['eventSource']!r} " \
       f"{s3_record['eventName']!r}"
    fence_record = next(r for r in seen_nokms.records if r.get("requestID") == fence_request)
    assert fence_record["eventName"] == "GetBucketTagging", (
        f"the excluding trail logged the later S3 call as {fence_record['eventName']!r}"
    )
    kms_in_excluding = sorted(
        r.get("eventName", "") for r in seen_nokms.records
        if r.get("eventSource") == "kms.amazonaws.com"
    )
    assert kms_in_excluding == [], (
        f"the trail excluding kms.amazonaws.com delivered {len(kms_in_excluding)} KMS "
        f"record(s): {kms_in_excluding[:10]!r}"
    )
    assert kms_request not in seen_nokms.request_ids(), (
        "the excluding trail delivered the KMS call the control trail logged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
