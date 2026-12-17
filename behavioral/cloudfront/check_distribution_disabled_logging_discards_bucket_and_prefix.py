"""distribution-disabled-logging-discards-bucket-and-prefix."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-disabled-logging-discards-bucket-and-prefix"
GROUP = "representation"
SERVICES = ["cloudfront"]

# AWS-managed CachingDisabled cache policy, a public id every account can reference.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"


def _tolerate(undo, *gone: str):
    """A cleanup that runs ``undo`` and treats only the resource's own not-found codes as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return _run


def _own_bucket(ctx, s3) -> str:
    """Create an empty private bucket in the run Region and register its delete."""
    bucket = ctx.unique_name("sim2real-cflog-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_tolerate(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    return bucket


def _await_deployed(cf, dist_id: str, budget_s: float = 1500.0) -> dict:
    """Poll GetDistribution until Status is Deployed; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        resp = cf.get_distribution(Id=dist_id)
        if resp["Distribution"]["Status"] == "Deployed":
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(
                f"distribution still {resp['Distribution']['Status']!r} after {budget_s}s"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _retire(cf, dist_id: str) -> None:
    """Delete a disabled distribution once it has deployed, then read it absent."""
    current = _await_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=current["ETag"])
    try:
        cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    raise AssertionError("the deleted distribution still answers GetDistribution")


def _config(reference: str, bucket: str, region: str, logging_on: bool) -> dict:
    """A disabled distribution on the check's bucket whose Logging names that same bucket."""
    return {
        "CallerReference": reference,
        "Comment": f"logging {'on' if logging_on else 'off'} {reference}",
        "Enabled": False,
        "Logging": {
            "Enabled": logging_on,
            "IncludeCookies": False,
            "Bucket": f"{bucket}.s3.amazonaws.com",
            "Prefix": "edge-logs/",
        },
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "own-bucket",
                    "DomainName": f"{bucket}.s3.{region}.amazonaws.com",
                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "own-bucket",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": _CACHING_DISABLED,
        },
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With Logging.Enabled false, CloudFront neither checks nor keeps the logging Bucket and
    Prefix: a bucket with ACLs disabled, refused as the target of enabled logging, is accepted
    when logging is off, and the stored config reads Bucket and Prefix back empty.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_LoggingConfig.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    tag_set = {"Items": [{"Key": "sim2real", "Value": CHECK}]}

    # Enabled logging must grant log delivery on the bucket's ACL, which a new bucket disables.
    on = _config(ctx.unique_name("sim2real-cflog-on-"), bucket, ctx.region, True)
    try:
        slipped = cf.create_distribution_with_tags(
            DistributionConfigWithTags={"DistributionConfig": on, "Tags": tag_set}
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        stray = slipped["Distribution"]["Id"]
        ctx.on_cleanup(_tolerate(lambda: _retire(cf, stray), "NoSuchDistribution"))
        raise AssertionError("enabled logging to a bucket without ACLs was accepted")
    assert got == (
        "InvalidArgument",
        "The S3 bucket that you specified for CloudFront logs does not enable ACL access: "
        f"{on['Logging']['Bucket']}",
    ), f"enabled logging to a bucket without ACLs answered {got!r}"

    off = _config(ctx.unique_name("sim2real-cflog-off-"), bucket, ctx.region, False)
    created = cf.create_distribution_with_tags(
        DistributionConfigWithTags={"DistributionConfig": off, "Tags": tag_set}
    )
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(_tolerate(lambda: _retire(cf, dist_id), "NoSuchDistribution"))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist_id), f"distribution id has shape {len(dist_id)} chars"
    arn = created["Distribution"]["ARN"]
    assert re.fullmatch(rf"arn:[a-z-]+:cloudfront::{ctx.account}:distribution/{dist_id}", arn), (
        "the distribution ARN does not name this account and the returned id"
    )

    stored = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]
    logging = stored["Logging"]
    assert logging["Enabled"] is False, f"Logging.Enabled read back {logging['Enabled']!r}"
    assert logging["Bucket"] == "", f"Logging.Bucket read back {logging['Bucket']!r}, expected ''"
    assert logging["Prefix"] == "", f"Logging.Prefix read back {logging['Prefix']!r}, expected ''"
    assert logging["IncludeCookies"] is False, (
        f"Logging.IncludeCookies read back {logging['IncludeCookies']!r}"
    )
    assert stored["Comment"] == off["Comment"], f"Comment read back {stored['Comment']!r}"
    origin_ids = [o["Id"] for o in stored["Origins"]["Items"]]
    assert origin_ids == ["own-bucket"], f"origins read back {origin_ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
