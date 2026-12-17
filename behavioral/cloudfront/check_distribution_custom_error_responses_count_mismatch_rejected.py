"""distribution-custom-error-responses-count-mismatch-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-custom-error-responses-count-mismatch-rejected"
GROUP = "validation"
SERVICES = ["cloudfront"]

# AWS-managed CachingDisabled cache policy, a public id every account can reference.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"


def _ignoring(undo, *gone: str):
    """A cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _go


def _wait_deployed(cf, dist_id: str, budget_s: float = 1500.0) -> dict:
    """GetDistribution until Status is Deployed, backing off; raise on budget."""
    stop = time.monotonic() + budget_s
    nap = 2.0
    while True:
        got = cf.get_distribution(Id=dist_id)
        status = got["Distribution"]["Status"]
        if status == "Deployed":
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"distribution status {status!r} after {budget_s}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 20.0)


def _remove_distribution(cf, dist_id: str) -> None:
    """Delete the disabled distribution after it deploys; confirm GetDistribution 404s."""
    got = _wait_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
    try:
        cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    raise AssertionError("GetDistribution still answers for the deleted distribution")


def _config(reference: str, bucket: str, region: str, errors: dict) -> dict:
    return {
        "CallerReference": reference,
        "Comment": reference,
        "Enabled": False,
        "CustomErrorResponses": errors,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "origin-a",
                    "DomainName": f"{bucket}.s3.{region}.amazonaws.com",
                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "origin-a",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_DISABLED,
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDistribution refuses CustomErrorResponses whose Quantity 0 disagrees with one Item
    (InconsistentQuantities) and stores nothing; Quantity 0 with Items omitted is accepted under
    the same CallerReference and reads back with no Items.
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cferr-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_ignoring(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    reference = ctx.unique_name("sim2real-cferr-ref-")
    tag_set = {"Items": [{"Key": "sim2real", "Value": CHECK}]}

    broken = _config(
        reference,
        bucket,
        ctx.region,
        {
            "Quantity": 0,
            "Items": [
                {"ErrorCode": 404, "ResponsePagePath": "/missing.html", "ResponseCode": "404"}
            ],
        },
    )
    try:
        slipped = cf.create_distribution_with_tags(
            DistributionConfigWithTags={"DistributionConfig": broken, "Tags": tag_set}
        )
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        stray = slipped["Distribution"]["Id"]
        ctx.on_cleanup(_ignoring(lambda: _remove_distribution(cf, stray), "NoSuchDistribution"))
        raise AssertionError("Quantity 0 with one Item was accepted, expected a refusal")
    assert (code, message) == (
        "InconsistentQuantities",
        "The specified quantity of CustomErrorResponses (0) does not match the actual quantity "
        "supplied (1).",
    ), f"Quantity 0 with one Item answered {code!r}: {message!r}"

    # The same CallerReference with another config would be DistributionAlreadyExists had the
    # refused request stored anything, so this create also proves the refusal left nothing.
    valid = _config(reference, bucket, ctx.region, {"Quantity": 0})
    created = cf.create_distribution_with_tags(
        DistributionConfigWithTags={"DistributionConfig": valid, "Tags": tag_set}
    )
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(_ignoring(lambda: _remove_distribution(cf, dist_id), "NoSuchDistribution"))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist_id), (
        f"the accepted distribution's id is {len(dist_id)} chars, not the E-prefixed form"
    )
    assert re.fullmatch(
        rf"arn:[a-z-]+:cloudfront::{ctx.account}:distribution/{dist_id}",
        created["Distribution"]["ARN"],
    ), "the accepted distribution's ARN does not name this account and its id"

    stored = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]
    errors = stored["CustomErrorResponses"]
    assert errors["Quantity"] == 0, f"CustomErrorResponses.Quantity read back {errors['Quantity']!r}"
    assert "Items" not in errors, f"CustomErrorResponses read back items {errors['Items']!r}"
    assert stored["CallerReference"] == reference, (
        f"the accepted distribution carries CallerReference {stored['CallerReference']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
