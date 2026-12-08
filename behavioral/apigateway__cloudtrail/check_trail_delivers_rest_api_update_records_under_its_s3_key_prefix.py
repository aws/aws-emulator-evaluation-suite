"""trail-delivers-rest-api-update-records-under-its-s3-key-prefix."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-delivers-rest-api-update-records-under-its-s3-key-prefix"
GROUP = "trail-delivery"
SERVICES = ["apigateway", "cloudtrail"]

# CloudTrail publishes log files about every 5 minutes; delivery is not guaranteed sooner.
_DELIVERY_BUDGET_S = 1200.0
# A trail can miss calls made in its first moments of logging, so a fresh write is made this often.
_REMARK_EVERY_S = 60.0
_MAX_MARKS = 18


def _gone(undo, *missing):
    """A cleanup that treats only the ``missing`` codes as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _log_bucket(ctx, s3, bucket, trail_arn, partition):
    """A private bucket whose policy lets only this trail write its log files."""
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    only_this_trail = {"StringEquals": {"aws:SourceArn": trail_arn}}
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "TrailReadsAcl", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
         "Condition": only_this_trail},
        {"Sid": "TrailWritesLogs", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/*/AWSLogs/{ctx.account}/*",
         "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                        "s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _empty_then_delete(s3, bucket):
    """Remove every log file and the bucket; a file landing mid-delete gets another round."""
    last = None
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchBucket":
                return
            if exc.response["Error"]["Code"] != "BucketNotEmpty":
                raise
            last = exc
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"log bucket {bucket} still not deletable after 6 rounds: {last}")


def _end_trail(ct, name):
    for undo in (lambda: ct.stop_logging(Name=name), lambda: ct.delete_trail(Name=name)):
        _gone(undo, "TrailNotFoundException")()


def _records(s3, bucket, prefix, seen):
    """Records of every log file under ``prefix`` not read before, with each file's key."""
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key in seen or not key.endswith(".json.gz"):
                continue
            seen.add(key)
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            for record in json.loads(gzip.decompress(body))["Records"]:
                out.append((key, record))
    return out


# timing:real-time — buffer: 180 s https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html
@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A trail writes each UpdateRestApi call on the caller's REST API to its own bucket, under the
    trail's S3KeyPrefix, as an apigateway.amazonaws.com write record naming that restApiId.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html
    """
    apigw = ctx.client("apigateway")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    trail = ctx.unique_name("sim2real-xsvc-agct")
    bucket = ctx.unique_name("sim2real-xsvc-agct").lower()[:63]
    key_prefix = "gateway-audit"
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    _log_bucket(ctx, s3, bucket, trail_arn, partition)

    made = ct.create_trail(Name=trail, S3BucketName=bucket, S3KeyPrefix=key_prefix,
                           IsMultiRegionTrail=False, IncludeGlobalServiceEvents=False,
                           TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _end_trail(ct, trail))
    assert made["TrailARN"] == trail_arn, (
        f"CreateTrail answered an ARN of shape {made['TrailARN'].split(':')[2:5]!r}, "
        f"expected the trail/{trail} ARN in {ctx.region}")
    assert made["S3KeyPrefix"] == key_prefix, f"CreateTrail echoed prefix {made.get('S3KeyPrefix')!r}"
    ct.start_logging(Name=trail)

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-agct"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi answered an id of length {len(api_id)} that is not [a-z0-9]{{10}}")

    def mark(n):
        apigw.update_rest_api(restApiId=api_id, patchOperations=[
            {"op": "replace", "path": "/description", "value": f"audit mark {n}"}])

    under = f"{key_prefix}/AWSLogs/{ctx.account}/CloudTrail/{ctx.region}/"
    seen: set[str] = set()
    marks = 1
    mark(marks)
    next_mark = time.monotonic() + _REMARK_EVERY_S
    deadline = time.monotonic() + min(_DELIVERY_BUDGET_S, ctx.time_left() - 120)
    hit = None
    while hit is None:
        for key, record in _records(s3, bucket, under, seen):
            if (record.get("eventName") == "UpdateRestApi"
                    and (record.get("requestParameters") or {}).get("restApiId") == api_id):
                hit = (key, record)
                break
        if hit is not None:
            break
        if time.monotonic() > deadline:
            status = ct.get_trail_status(Name=trail)
            raise AssertionError(
                f"no UpdateRestApi record for the check's REST API reached {under!r} in "
                f"{len(seen)} log file(s) after {marks} write(s); trail status delivery error "
                f"{status.get('LatestDeliveryError')!r}")
        if time.monotonic() >= next_mark and marks < _MAX_MARKS:
            marks += 1
            mark(marks)
            next_mark = time.monotonic() + _REMARK_EVERY_S
        time.sleep(2)

    key, record = hit
    assert key.startswith(under), f"log file key {key!r} is not under {under!r}"
    tail = key[len(under):].split("/")
    assert len(tail) == 4 and all(p.isdigit() for p in tail[:3]), (
        f"log file key tail {tail!r} is not YYYY/MM/DD/<file>")
    assert tail[3].startswith(f"{ctx.account}_CloudTrail_{ctx.region}_"), (
        f"log file name {tail[3]!r} does not start <account>_CloudTrail_<region>_")
    got = {k: record.get(k) for k in ("eventSource", "awsRegion", "recipientAccountId",
                                       "eventType", "readOnly", "eventCategory")}
    want = {"eventSource": "apigateway.amazonaws.com", "awsRegion": ctx.region,
            "recipientAccountId": ctx.account, "eventType": "AwsApiCall", "readOnly": False,
            "eventCategory": "Management"}
    assert got == want, f"UpdateRestApi record fields {got!r}, expected {want!r}"
    assert "errorCode" not in record, f"the record carries errorCode {record.get('errorCode')!r}"

    # Nothing lands at the bucket root when the trail names a key prefix.
    stray = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="AWSLogs/") for o in page.get("Contents", [])]
    assert stray == [], f"{len(stray)} object(s) were written outside the trail's key prefix"

    status = ct.get_trail_status(Name=trail)
    assert status["IsLogging"] is True, f"GetTrailStatus IsLogging is {status['IsLogging']!r}"
    assert "LatestDeliveryTime" in status, (
        f"GetTrailStatus reports no LatestDeliveryTime after a delivery; keys {sorted(status)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
