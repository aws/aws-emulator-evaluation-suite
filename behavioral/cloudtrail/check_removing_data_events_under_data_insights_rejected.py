"""removing-data-events-under-data-insights-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "removing-data-events-under-data-insights-rejected"
GROUP = "insights"
SERVICES = ["cloudtrail"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _gone_ok(undo, *absent_codes):
    """Cleanup that runs ``undo``; only the resource's own not-found codes are swallowed."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _drain_bucket(s3, bucket):
    """Delete every object CloudTrail wrote into the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise AssertionError(f"{len(errors)} object(s) not deleted from the log bucket")
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, bucket, trail_arn):
    """A bucket whose policy lets only this one trail check the ACL and write logs."""
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_ok(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ReadAcl", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
            {"Sid": "PutLogs", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))


def _settle(read, want, budget_s=60.0):
    """Poll ``read()`` every 2 s until it equals ``want``; return the last value read."""
    deadline = time.monotonic() + budget_s
    value = read()
    while value != want and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


def _names(ct, trail):
    """The names of the trail's advanced event selectors, sorted."""
    return sorted(s["Name"] for s in
                  ct.get_event_selectors(TrailName=trail).get("AdvancedEventSelectors", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While Insights runs on a trail's data events, PutEventSelectors that drops every data
    selector is refused and leaves the selectors as they were; with data events kept it applies.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ct-insdrop-")
    bucket = ctx.unique_name("sim2real-ct-insdrop-").lower()
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    management = {"Name": "management", "FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Management"]}]}

    def objects_under(name, prefix):
        return {"Name": name, "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            {"Field": "resources.ARN", "StartsWith": [f"arn:aws:s3:::{bucket}/{prefix}/"]}]}

    _log_bucket(ctx, s3, bucket, trail_arn)
    ct.create_trail(Name=trail, S3BucketName=bucket,
                    TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=[
        management, objects_under("orders", "orders")])
    ct.put_insight_selectors(TrailName=trail, InsightSelectors=[
        {"InsightType": "ApiErrorRateInsight", "EventCategories": ["Data"]}])
    before = _settle(lambda: _names(ct, trail), ["management", "orders"])
    assert before == ["management", "orders"], f"selectors before the change: {before!r}"

    code, message = _refusal(lambda: ct.put_event_selectors(
        TrailName=trail, AdvancedEventSelectors=[management]))
    assert code == "InvalidEventSelectorsException", f"refusal code was {code!r}: {message!r}"
    assert message == (
        "Data event selectors cannot be removed because Insights for data events is enabled"
        " for this trail."
    ), f"refusal message was {message!r}"
    after = _names(ct, trail)
    assert after == before, f"the refused request changed the selectors to {after!r}"

    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=[
        management, objects_under("invoices", "invoices")])
    moved = _settle(lambda: _names(ct, trail), ["invoices", "management"])
    assert moved == ["invoices", "management"], f"the accepted change read back as {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
