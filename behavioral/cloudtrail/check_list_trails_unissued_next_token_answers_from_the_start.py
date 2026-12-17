"""list-trails-unissued-next-token-answers-from-the-start."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-trails-unissued-next-token-answers-from-the-start"
GROUP = "listing"
SERVICES = ["cloudtrail"]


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


def _walk(ct, token=None):
    """Every ListTrails page from ``token``, following NextToken until absent; a repeat fails."""
    pages, issued = [], set()
    while True:
        page = ct.list_trails(NextToken=token) if token else ct.list_trails()
        pages.append(page.get("Trails", []))
        token = page.get("NextToken")
        if not token:
            return pages
        assert token not in issued, "ListTrails issued the same NextToken twice"
        issued.add(token)


def _walk_until_listed(ct, arn, budget_s=60.0):
    """Walk ListTrails every 2 s until ``arn`` is listed; return the last walk's pages."""
    deadline = time.monotonic() + budget_s
    pages = _walk(ct)
    while arn not in {t["TrailARN"] for p in pages for t in p} and time.monotonic() < deadline:
        time.sleep(2)
        pages = _walk(ct)
    return pages


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTrails walked by NextToken lists the caller's trail exactly once; this pins observed
    AWS behavior, not documented behavior: a NextToken it never issued is not refused, and the
    walk that starts from it lists the caller's trail exactly once, as an untokened walk does.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ct-lsttok-")
    bucket = ctx.unique_name("sim2real-ct-lsttok-").lower()
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    _log_bucket(ctx, s3, bucket, trail_arn)
    ct.create_trail(Name=trail, S3BucketName=bucket,
                    TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))

    pages = _walk_until_listed(ct, trail_arn)
    listed = [t for page in pages for t in page]
    arns = [t["TrailARN"] for t in listed]
    assert len(arns) == len(set(arns)), f"the walk listed {len(arns) - len(set(arns))} ARN(s) twice"
    mine = [t for t in listed if t["TrailARN"] == trail_arn]
    assert mine == [{"TrailARN": trail_arn, "Name": trail, "HomeRegion": ctx.region}], (
        f"the walk listed the trail as {mine!r}"
    )

    forged = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXRva2Vu"
    from_forged = [t for page in _walk(ct, forged) for t in page]
    got = [t for t in from_forged if t["TrailARN"] == trail_arn]
    assert got == mine, f"the walk from an unissued token listed the trail as {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
