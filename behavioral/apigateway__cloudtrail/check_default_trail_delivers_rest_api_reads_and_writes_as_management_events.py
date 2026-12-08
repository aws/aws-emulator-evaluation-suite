"""default-trail-delivers-rest-api-reads-and-writes-as-management-events."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-trail-delivers-rest-api-reads-and-writes-as-management-events"
GROUP = "observability"
SERVICES = ["apigateway", "cloudtrail"]

# CloudTrail delivers a log file about every five minutes and promises no bound.
_DELIVERY_BUDGET_S = 1200
# A trail that just started logging may miss its first calls, so the pair is re-issued.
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


def _trail_bucket(ctx, s3, bucket: str, trail_arn: str) -> None:
    """A private bucket whose policy lets CloudTrail deliver only for ``trail_arn``."""
    kw = {}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    partition = trail_arn.split(":")[1]
    cond = {"StringEquals": {"aws:SourceArn": trail_arn}}
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AclCheck", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
         "Condition": cond},
        {"Sid": "Write", "Effect": "Allow",
         "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
         "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                        "s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _api_records(s3, bucket: str, prefix: str, seen: set, api_id: str) -> list[dict]:
    """Records whose restApiId request parameter is ``api_id``, in log files not read before."""
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"] in seen or not obj["Key"].endswith(".json.gz"):
                continue
            seen.add(obj["Key"])
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            for record in json.loads(gzip.decompress(body))["Records"]:
                params = record.get("requestParameters") or {}
                if record.get("eventSource") == "apigateway.amazonaws.com" and \
                        params.get("restApiId") == api_id:
                    found.append(record)
    return found


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A trail created with no event selectors logs all management events: its selector reads back
    as ReadWriteType All, and its S3 log files carry both a read and a write of the check's REST API.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html
    """
    ct, s3, apigw = ctx.client("cloudtrail"), ctx.client("s3"), ctx.client("apigateway")
    name = ctx.unique_name("sim2real-xsvc-ctagw")
    bucket = ctx.unique_name("sim2real-xsvc-ctagw").lower()[:63]
    partition = ct.meta.partition
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}"
    _trail_bucket(ctx, s3, bucket, trail_arn)

    created = ct.create_trail(Name=name, S3BucketName=bucket,
                              TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))
    assert created["TrailARN"] == trail_arn, "CreateTrail returned a different trail ARN"
    assert created["IsMultiRegionTrail"] is False, "a trail created without the flag is multi-Region"

    selectors = ct.get_event_selectors(TrailName=name)["EventSelectors"]
    facts = [(s["ReadWriteType"], s["IncludeManagementEvents"], s.get("DataResources", []))
             for s in selectors]
    assert facts == [("All", True, [])], (
        f"a trail created without selectors reads back selectors {facts!r}, "
        "expected one selector (All, management events, no data resources)"
    )
    ct.start_logging(Name=name)
    ctx.on_cleanup(_teardown(lambda: ct.stop_logging(Name=name), "TrailNotFoundException"))

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-ctagw"),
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
                {"op": "replace", "path": "/description", "value": f"revision {issued}"}])
            apigw.get_rest_api(restApiId=api_id)
            issued += 1
            next_issue = time.monotonic() + _REISSUE_S
        records.extend(_api_records(s3, bucket, prefix, seen, api_id))
        kinds = {(r["eventName"], r["readOnly"]) for r in records}
        if ("UpdateRestApi", False) in kinds and ("GetRestApi", True) in kinds:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s the trail's {len(seen)} log file(s) held REST API "
                f"records {sorted(kinds)!r}, expected an UpdateRestApi write and a GetRestApi read"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, _LIST_CAP_S)

    for record in records:
        shape = (record["eventCategory"], record["managementEvent"], record["eventType"],
                 record["awsRegion"], record["recipientAccountId"] == ctx.account)
        assert shape == ("Management", True, "AwsApiCall", ctx.region, True), (
            f"{record['eventName']} was delivered as (category, management, type, region, "
            f"own account) {shape!r}, expected ('Management', True, 'AwsApiCall', "
            f"{ctx.region!r}, True)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
