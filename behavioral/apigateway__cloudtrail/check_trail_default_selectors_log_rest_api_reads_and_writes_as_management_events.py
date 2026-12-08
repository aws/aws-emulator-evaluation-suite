"""trail-default-selectors-log-rest-api-reads-and-writes-as-management-events."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-default-selectors-log-rest-api-reads-and-writes-as-management-events"
GROUP = "trail-delivery"
SERVICES = ["apigateway", "cloudtrail"]

# CloudTrail publishes log files about every 5 minutes; delivery is not guaranteed sooner.
_DELIVERY_BUDGET_S = 1200.0
# A trail can miss calls made in its first moments of logging, so fresh calls are made this often.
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
    """A trail created without event selectors logs management events, reads and writes alike:
    GetRestApi arrives readOnly and UpdateRestApi arrives as a write, both Management events.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html
    """
    apigw = ctx.client("apigateway")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    trail = ctx.unique_name("sim2real-xsvc-agsel")
    bucket = ctx.unique_name("sim2real-xsvc-agsel").lower()[:63]
    key_prefix = "selectors"
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    _log_bucket(ctx, s3, bucket, trail_arn, partition)

    ct.create_trail(Name=trail, S3BucketName=bucket, S3KeyPrefix=key_prefix,
                    IsMultiRegionTrail=False, IncludeGlobalServiceEvents=False,
                    TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _end_trail(ct, trail))

    selectors = ct.get_event_selectors(TrailName=trail)
    assert selectors["TrailARN"] == trail_arn, "GetEventSelectors names another trail"
    assert "AdvancedEventSelectors" not in selectors, (
        f"a fresh trail reports advanced selectors {selectors.get('AdvancedEventSelectors')!r}")
    basic = selectors.get("EventSelectors")
    assert basic == [{"ReadWriteType": "All", "IncludeManagementEvents": True,
                      "DataResources": [], "ExcludeManagementEventSources": []}], (
        f"a trail created without selectors reports EventSelectors {basic!r}, expected one "
        f"selector logging all management events and no data resources")
    ct.start_logging(Name=trail)

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-agsel"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi answered an id of length {len(api_id)} that is not [a-z0-9]{{10}}")

    def mark(n):
        apigw.get_rest_api(restApiId=api_id)
        apigw.update_rest_api(restApiId=api_id, patchOperations=[
            {"op": "replace", "path": "/description", "value": f"selector mark {n}"}])

    under = f"{key_prefix}/AWSLogs/{ctx.account}/CloudTrail/{ctx.region}/"
    seen: set[str] = set()
    found: dict[str, dict] = {}
    marks = 1
    mark(marks)
    next_mark = time.monotonic() + _REMARK_EVERY_S
    deadline = time.monotonic() + min(_DELIVERY_BUDGET_S, ctx.time_left() - 120)
    while set(found) != {"GetRestApi", "UpdateRestApi"}:
        for _key, record in _records(s3, bucket, under, seen):
            name = record.get("eventName")
            if (name in ("GetRestApi", "UpdateRestApi") and name not in found
                    and (record.get("requestParameters") or {}).get("restApiId") == api_id):
                found[name] = record
        if set(found) == {"GetRestApi", "UpdateRestApi"}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {marks} round(s) of calls on the check's REST API, {len(seen)} log "
                f"file(s) held records only for {sorted(found)!r}; expected GetRestApi and "
                f"UpdateRestApi")
        if time.monotonic() >= next_mark and marks < _MAX_MARKS:
            marks += 1
            mark(marks)
            next_mark = time.monotonic() + _REMARK_EVERY_S
        time.sleep(2)

    for name, read_only in (("GetRestApi", True), ("UpdateRestApi", False)):
        record = found[name]
        got = {k: record.get(k) for k in ("eventSource", "readOnly", "eventCategory",
                                           "managementEvent", "awsRegion")}
        want = {"eventSource": "apigateway.amazonaws.com", "readOnly": read_only,
                "eventCategory": "Management", "managementEvent": True,
                "awsRegion": ctx.region}
        assert got == want, f"{name} record fields {got!r}, expected {want!r}"

    after = ct.get_event_selectors(TrailName=trail)["EventSelectors"]
    assert after == basic, f"logging changed the trail's selectors to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
