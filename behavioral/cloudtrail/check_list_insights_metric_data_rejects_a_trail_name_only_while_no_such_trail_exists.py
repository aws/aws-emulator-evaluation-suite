"""list-insights-metric-data-rejects-a-trail-name-only-while-no-such-trail-exists."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-metric-data-rejects-a-trail-name-only-while-no-such-trail-exists"
GROUP = "insights-metric-data"
SERVICES = ["cloudtrail"]

_QUERY = {
    "EventSource": "cloudtrail.amazonaws.com",
    "EventName": "PutEventSelectors",
    "InsightType": "ApiCallRateInsight",
}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _cleanup(undo, *gone_codes):
    """Cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _trail_names(ct):
    names = set()
    for page in ct.get_paginator("list_trails").paginate():
        names.update(t["Name"] for t in page["Trails"])
    return names


def _delivery_policy(bucket, account, trail_arn):
    """Bucket policy letting CloudTrail deliver for this one trail only."""
    principal = {"Service": "cloudtrail.amazonaws.com"}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "TrailAclRead", "Effect": "Allow", "Principal": principal,
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
            {"Sid": "TrailLogWrite", "Effect": "Allow", "Principal": principal,
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    })


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A TrailName that names no trail is refused with InvalidParameterException before the trail
    exists and again once it is deleted, by name and by ARN; the same name is accepted while a
    trail holds it, and again after a trail of that name is created anew.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-behav-ct-limd-")
    arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}"

    def lookup(trail):
        return ct.list_insights_metric_data(TrailName=trail, **_QUERY)

    def expect_unknown(trail, when):
        code, message = _refusal(lambda: lookup(trail))
        assert code == "InvalidParameterException", f"{when}: expected InvalidParameterException, got {code!r}"
        assert message.startswith("The TrailName ") and message.endswith(
            " is not a valid trail name or ARN."
        ), f"{when}: unexpected refusal message {message!r}"

    expect_unknown(name, "before the trail exists")

    bucket = name
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_cleanup(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_policy(Bucket=bucket, Policy=_delivery_policy(bucket, ctx.account, arn))

    def create_trail():
        made = ct.create_trail(Name=name, S3BucketName=bucket,
                               TagsList=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_cleanup(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))
        return made

    first = create_trail()
    assert first["TrailARN"] == arn, f"CreateTrail returned an ARN of another form: {first['TrailARN']!r}"
    live = lookup(name)
    assert live.get("TrailARN") == arn, f"a live trail's name resolved to {live.get('TrailARN')!r}"

    ct.delete_trail(Name=name)
    assert name not in _trail_names(ct), "ListTrails still lists the deleted trail"
    expect_unknown(name, "after the trail is deleted, by name")
    expect_unknown(arn, "after the trail is deleted, by ARN")

    again = create_trail()
    assert again["TrailARN"] == arn, f"the recreated trail has ARN {again['TrailARN']!r}"
    revived = lookup(arn)
    assert revived.get("TrailARN") == arn, f"the recreated trail's ARN resolved to {revived.get('TrailARN')!r}"
    assert revived["Timestamps"] == [] and revived["Values"] == [], (
        f"a trail with Insights never enabled reported data points: {revived!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
