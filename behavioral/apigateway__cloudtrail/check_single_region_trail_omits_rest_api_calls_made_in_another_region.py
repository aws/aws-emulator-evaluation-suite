"""single-region-trail-omits-rest-api-calls-made-in-another-region."""
from __future__ import annotations

import datetime
import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "single-region-trail-omits-rest-api-calls-made-in-another-region"
GROUP = "trail-delivery"
SERVICES = ["apigateway", "cloudtrail"]

# CloudTrail publishes log files about every 5 minutes; delivery is not guaranteed sooner.
_DELIVERY_BUDGET_S = 1200.0
# A trail can miss calls made in its first moments of logging, so fresh calls are made this often.
_REMARK_EVERY_S = 60.0
_MAX_MARKS = 12
# The Region outside the trail: any Region other than the run's own serves.
_ELSEWHERE = ("us-east-1", "us-east-2")
# Event history allows two lookups a second per Region; one every 15 s stays well below it.
_LOOKUP_EVERY_S = 15.0
_MAX_LOOKUPS = 40
_REST_API_ID = re.compile(r"[a-z0-9]{10}")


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


def _probe_id(ctx):
    """A REST API id no account holds, unique to this call, in the service's 10-character form."""
    api_id = "".join(c for c in ctx.unique_name("q").lower() if c.isalnum())[-10:]
    assert _REST_API_ID.fullmatch(api_id), f"probe id of length {len(api_id)} is not [a-z0-9]{{10}}"
    return api_id


def _refused_update(ctx, client, api_id):
    """UpdateRestApi on an id that does not exist: a write management event that changes nothing."""
    try:
        client.update_rest_api(restApiId=api_id, patchOperations=[
            {"op": "replace", "path": "/description", "value": "never applied"}])
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError("UpdateRestApi on an id never created succeeded")
    # The message names the caller's account and the id; both are replaced by placeholders.
    got = (code, message.replace(ctx.account, "<account>").replace(api_id, "<api-id>"))
    want = ("NotFoundException", "Invalid API identifier specified <account>:<api-id>")
    assert got == want, f"UpdateRestApi on an unknown id answered {got!r}, expected {want!r}"


def _history(ct, start, ids):
    """Event history records of UpdateRestApi since ``start`` that name one of ``ids``."""
    out = []
    for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdateRestApi"}],
            StartTime=start, PaginationConfig={"MaxItems": 200}):
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("restApiId") in ids:
                out.append(record)
    return out


# timing:real-time — buffer: 180 s https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html
@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A single-Region trail delivers the API Gateway calls made in its home Region and never one
    made in another Region, even after two of its own Region's calls have been delivered and that
    other Region's own event history has recorded its call.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html
    """
    started = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)
    elsewhere = next(r for r in _ELSEWHERE if r != ctx.region)
    home_api = ctx.client("apigateway")
    away_api = ctx.client("apigateway", region=elsewhere)
    ct = ctx.client("cloudtrail")
    away_ct = ctx.client("cloudtrail", region=elsewhere)
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    trail = ctx.unique_name("sim2real-xsvc-agreg")
    bucket = ctx.unique_name("sim2real-xsvc-agreg").lower()[:63]
    key_prefix = "regional"
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    _log_bucket(ctx, s3, bucket, trail_arn, partition)

    ct.create_trail(Name=trail, S3BucketName=bucket, S3KeyPrefix=key_prefix,
                    IsMultiRegionTrail=False, IncludeGlobalServiceEvents=False,
                    TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _end_trail(ct, trail))
    described = ct.describe_trails(trailNameList=[trail])["trailList"]
    shape = [(t["Name"], t["IsMultiRegionTrail"], t["HomeRegion"]) for t in described]
    assert shape == [(trail, False, ctx.region)], (
        f"DescribeTrails shows {[(s[1], s[2]) for s in shape]!r} as (multi-Region, home), "
        f"expected [(False, {ctx.region!r})]")
    ct.start_logging(Name=trail)

    seen: set[str] = set()
    records: list[dict] = []
    away_ids: list[str] = []
    marks = 0

    def pair():
        nonlocal marks
        marks += 1
        home_id, away_id = _probe_id(ctx), _probe_id(ctx)
        _refused_update(ctx, home_api, home_id)
        _refused_update(ctx, away_api, away_id)
        away_ids.append(away_id)
        return home_id

    def delivered(api_ids):
        return {(r.get("requestParameters") or {}).get("restApiId") for r in records} & api_ids

    deadline = time.monotonic() + min(_DELIVERY_BUDGET_S, ctx.time_left() - 120)
    # Two barriers: the home Region's calls of one round, then those of a later round.
    for barrier in range(2):
        home_ids = {pair()}
        next_mark = time.monotonic() + _REMARK_EVERY_S
        while not delivered(home_ids):
            records.extend(r for _k, r in _records(s3, bucket, key_prefix + "/", seen))
            if delivered(home_ids):
                break
            assert time.monotonic() < deadline, (
                f"barrier {barrier + 1}: none of {len(home_ids)} home-Region UpdateRestApi call(s) "
                f"reached the trail's bucket in {len(seen)} log file(s)")
            if time.monotonic() >= next_mark and marks < _MAX_MARKS:
                home_ids.add(pair())
                next_mark = time.monotonic() + _REMARK_EVERY_S
            time.sleep(2)

    home_record = next(r for r in records
                       if (r.get("requestParameters") or {}).get("restApiId") in home_ids)
    got = {k: home_record.get(k) for k in ("eventSource", "eventName", "errorCode", "awsRegion")}
    want = {"eventSource": "apigateway.amazonaws.com", "eventName": "UpdateRestApi",
            "errorCode": "NotFoundException", "awsRegion": ctx.region}
    assert got == want, f"the home-Region refused call was logged as {got!r}, expected {want!r}"

    # Positive control: the other Region's own event history records the call the trail omits.
    lookups, away_records = 0, []
    while not away_records:
        lookups += 1
        away_records = _history(away_ct, started, set(away_ids))
        if away_records:
            break
        assert time.monotonic() < deadline and lookups < _MAX_LOOKUPS, (
            f"none of {len(away_ids)} UpdateRestApi call(s) made in {elsewhere} reached that "
            f"Region's event history in {lookups} lookup(s)")
        time.sleep(_LOOKUP_EVERY_S)
    got = {k: away_records[0].get(k) for k in ("eventSource", "eventName", "errorCode",
                                                "awsRegion")}
    want = {"eventSource": "apigateway.amazonaws.com", "eventName": "UpdateRestApi",
            "errorCode": "NotFoundException", "awsRegion": elsewhere}
    assert got == want, f"{elsewhere} event history logged the refused call as {got!r}, expected {want!r}"

    # Every log file delivered by now, read after the other Region recorded its call.
    records.extend(r for _k, r in _records(s3, bucket, key_prefix + "/", seen))
    leaked = sorted(delivered(set(away_ids)))
    assert leaked == [], (
        f"{len(leaked)} of {len(away_ids)} UpdateRestApi call(s) made in {elsewhere} were "
        f"delivered by a trail whose home is {ctx.region}")
    regions = sorted({r.get("awsRegion") for r in records})
    assert regions == [ctx.region], (
        f"the single-Region trail delivered records for Regions {regions!r}, expected only "
        f"{[ctx.region]!r}")
    away_keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=key_prefix + "/") for o in page.get("Contents", [])
        if f"/CloudTrail/{elsewhere}/" in o["Key"]]
    assert away_keys == [], f"{len(away_keys)} log file(s) were written for {elsewhere}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
