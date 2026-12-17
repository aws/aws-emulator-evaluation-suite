"""get-insight-selectors-outside-home-region-rejected-by-name-and-arn."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-insight-selectors-outside-home-region-rejected-by-name-and-arn"
GROUP = "home-region"
SERVICES = ["cloudtrail"]

_SELECTORS = [{"InsightType": "ApiCallRateInsight"}]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _bucket_for(ctx, s3, trail_name):
    """Our own bucket whose policy admits CloudTrail delivery for ``trail_name``."""
    bucket = ctx.unique_name("sim2real-behav-cthome-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region that takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    source = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail_name}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Acl", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": source}}},
            {"Sid": "Put", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control",
                                            "aws:SourceArn": source}}},
        ],
    }))
    return bucket


def _types(resp):
    return sorted(s["InsightType"] for s in resp.get("InsightSelectors", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A single-Region trail's Insights selectors are read only in its home Region: there the name
    and the ARN both return them, while from another Region both are refused as an unknown trail.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    # A Region other than the run's, for read calls only: nothing is created there.
    foreign = "us-west-2" if ctx.region == "us-east-1" else "us-east-1"
    away = ctx.client("cloudtrail", region=foreign)

    name = ctx.unique_name("sim2real-behav-cthome-")
    bucket = _bucket_for(ctx, s3, name)
    trail_arn = ct.create_trail(
        Name=name, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )["TrailARN"]
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))
    assert trail_arn == f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}", trail_arn

    put = ct.put_insight_selectors(TrailName=name, InsightSelectors=_SELECTORS)
    assert _types(put) == ["ApiCallRateInsight"], f"PutInsightSelectors answered {put!r}"

    for ident in (name, trail_arn):
        home = ct.get_insight_selectors(TrailName=ident)
        assert home["TrailARN"] == trail_arn, f"home read of {ident!r} named {home.get('TrailARN')!r}"
        assert _types(home) == ["ApiCallRateInsight"], f"home read of {ident!r}: {_types(home)!r}"

    unknown = "Unknown trail: <trail> for the user: <account>"
    for ident in (name, trail_arn):
        code, msg = _refusal(lambda i=ident: away.get_insight_selectors(TrailName=i))
        shaped = (msg or "").replace(name, "<trail>").replace(ctx.account, "<account>")
        assert (code, shaped) == ("TrailNotFoundException", unknown), (code, shaped)

    again = ct.get_insight_selectors(TrailName=trail_arn)
    assert _types(again) == ["ApiCallRateInsight"], f"home read after the refusals: {_types(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
