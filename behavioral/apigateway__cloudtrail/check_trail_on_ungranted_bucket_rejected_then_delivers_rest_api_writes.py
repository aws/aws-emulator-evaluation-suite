"""trail-on-ungranted-bucket-rejected-then-delivers-rest-api-writes."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-on-ungranted-bucket-rejected-then-delivers-rest-api-writes"
GROUP = "overly-permissive"
SERVICES = ["apigateway", "cloudtrail"]

# CloudTrail delivers a log file about every five minutes and promises no bound.
_DELIVERY_BUDGET_S = 1200
# A trail that just started logging may miss its first calls, so the write is re-issued.
_REISSUE_S = 120
# Log files land minutes apart, so bucket listings back off to this interval.
_LIST_CAP_S = 30


def _teardown(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a late object is deleted on the next round."""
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
            time.sleep(2 ** attempt)


def _grant_cloudtrail(ctx, s3, bucket: str, trail_arn: str) -> None:
    """Let CloudTrail check the ACL of ``bucket`` and write logs into it, only for ``trail_arn``."""
    partition = trail_arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "TrailAcl", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
         "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
        {"Sid": "TrailWrite", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
         "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                        "s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _api_records(s3, bucket: str, prefix: str, seen: set, api_id: str) -> list[dict]:
    """Records naming ``api_id`` in log files under ``prefix`` not read before."""
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"] in seen or not obj["Key"].endswith(".json.gz"):
                continue
            seen.add(obj["Key"])
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            for record in json.loads(gzip.decompress(body))["Records"]:
                if record.get("eventSource") == "apigateway.amazonaws.com" and \
                        api_id in json.dumps(record.get("requestParameters")):
                    found.append(record)
    return found


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CreateTrail is refused for a bucket whose policy does not grant CloudTrail, and no trail
    exists; once the bucket grants that trail, the same CreateTrail succeeds and its S3 log files
    carry the check's REST API writes.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html
    """
    ct, s3, apigw = ctx.client("cloudtrail"), ctx.client("s3"), ctx.client("apigateway")
    name = ctx.unique_name("sim2real-xsvc-ctgrant")
    bucket = ctx.unique_name("sim2real-xsvc-ctgrant").lower()[:63]
    trail_arn = f"arn:{ct.meta.partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}"
    kw = {}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def create():
        return ct.create_trail(Name=name, S3BucketName=bucket,
                               TagsList=[{"Key": "sim2real", "Value": CHECK}])

    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))
    code, message = _refusal(create)
    got = (code, message.replace(bucket, "<bucket>"))
    assert got == ("InsufficientS3BucketPolicyException",
                   "Incorrect S3 bucket policy is detected for bucket: <bucket>"), (
        f"CreateTrail on the ungranted bucket answered {got!r}"
    )
    code, message = _refusal(lambda: ct.get_trail(Name=name))
    absent = (code, message.replace(name, "<trail>").replace(ctx.account, "<account>"))
    assert absent == ("TrailNotFoundException", "Unknown trail: <trail> for the user: <account>"), (
        f"GetTrail after the refused create answered {absent!r}"
    )
    held = s3.list_objects_v2(Bucket=bucket).get("KeyCount", 0)
    assert held == 0, f"the refused trail left {held} object(s) in its bucket"

    _grant_cloudtrail(ctx, s3, bucket, trail_arn)
    created = create()
    assert created["TrailARN"] == trail_arn, "the granted CreateTrail returned a different ARN"
    ct.start_logging(Name=name)
    ctx.on_cleanup(_teardown(lambda: ct.stop_logging(Name=name), "TrailNotFoundException"))

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-ctgrant"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi returned an id of {len(api_id)} characters, not 10 lowercase alphanumerics"
    )
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id),
                             "NotFoundException"))

    prefix = f"AWSLogs/{ctx.account}/CloudTrail/{ctx.region}/"
    budget = min(_DELIVERY_BUDGET_S, ctx.time_left() - 120)
    deadline = time.monotonic() + budget
    seen: set = set()
    records: list[dict] = []
    issued, next_issue, pause = 0, 0.0, 2.0
    while True:
        if time.monotonic() >= next_issue and issued < 8:
            apigw.update_rest_api(restApiId=api_id, patchOperations=[
                {"op": "replace", "path": "/description", "value": f"edit {issued}"}])
            issued += 1
            next_issue = time.monotonic() + _REISSUE_S
        records.extend(_api_records(s3, bucket, prefix, seen, api_id))
        writes = [r for r in records if r["eventName"] == "UpdateRestApi"]
        if writes:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s the granted trail's {len(seen)} log file(s) held no "
                f"UpdateRestApi record for the REST API; saw {sorted(r['eventName'] for r in records)!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, _LIST_CAP_S)

    facts = (writes[0]["readOnly"], writes[0]["eventCategory"], writes[0]["awsRegion"])
    assert facts == (False, "Management", ctx.region), (
        f"the delivered UpdateRestApi record is (readOnly, category, region) {facts!r}, "
        f"expected (False, 'Management', {ctx.region!r})"
    )
    status = ct.get_trail_status(Name=name)
    assert status["IsLogging"] is True and status.get("LatestDeliveryTime"), (
        f"GetTrailStatus after a delivery reports IsLogging {status['IsLogging']!r} and "
        f"LatestDeliveryTime {status.get('LatestDeliveryTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
