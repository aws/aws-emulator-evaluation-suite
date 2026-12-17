"""data-category-insights-rejected-on-trail-without-data-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-category-insights-rejected-on-trail-without-data-events"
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
    only_this_trail = {"StringEquals": {"aws:SourceArn": trail_arn}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ReadAcl", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": only_this_trail},
            {"Sid": "PutLogs", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))


def _insight_state(ct, trail):
    """The trail's selectors as {type: sorted categories}, or None while Insights is off."""
    try:
        got = ct.get_insight_selectors(TrailName=trail)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InsightNotEnabledException":
            return None
        raise
    return {s["InsightType"]: sorted(s.get("EventCategories", [])) for s in got["InsightSelectors"]}


def _settle(read, want, budget_s=60.0):
    """Poll ``read()`` every 2 s until it equals ``want``; return the last value read."""
    deadline = time.monotonic() + budget_s
    value = read()
    while value != want and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Insights on the Data category needs a trail that logs data events: a management-only trail
    refuses it and keeps Insights off, while the Management category is accepted on that trail.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ct-insdata-")
    bucket = ctx.unique_name("sim2real-ct-insdata-").lower()
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    _log_bucket(ctx, s3, bucket, trail_arn)
    created = ct.create_trail(Name=trail, S3BucketName=bucket,
                              TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert created["TrailARN"] == trail_arn, f"trail ARN {created['TrailARN']!r} != {trail_arn!r}"

    code, message = _refusal(lambda: ct.put_insight_selectors(
        TrailName=trail,
        InsightSelectors=[{"InsightType": "ApiErrorRateInsight", "EventCategories": ["Data"]}],
    ))
    assert code == "InvalidParameterException", f"refusal code was {code!r}: {message!r}"
    assert message == (
        "Insights for data events can only be enabled for trails that log data events."
    ), f"refusal message was {message!r}"

    state = _insight_state(ct, trail)
    assert state is None, f"the refused request left Insights enabled with {state!r}"
    assert ct.get_trail(Name=trail)["Trail"]["HasInsightSelectors"] is False, (
        "GetTrail reports Insights selectors after the refused request"
    )

    accepted = ct.put_insight_selectors(
        TrailName=trail,
        InsightSelectors=[{"InsightType": "ApiErrorRateInsight", "EventCategories": ["Management"]}],
    )
    echoed = [(s["InsightType"], s.get("EventCategories")) for s in accepted["InsightSelectors"]]
    assert echoed == [("ApiErrorRateInsight", ["Management"])], f"put answered {echoed!r}"
    want = {"ApiErrorRateInsight": ["Management"]}
    state = _settle(lambda: _insight_state(ct, trail), want)
    assert state == want, f"GetInsightSelectors read {state!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
