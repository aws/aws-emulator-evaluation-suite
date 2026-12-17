"""create-distribution-oac-s3-origin-config-omitting-origin-access-identity-rejected."""

from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-distribution-oac-s3-origin-config-omitting-origin-access-identity-rejected"
GROUP = "distribution"
SERVICES = ["cloudfront", "s3"]

_OMITTED_REFUSAL = (
    "MalformedXML",
    "1 validation error detected: Value null at "
    "'distributionConfig.origins.items.1.member.s3OriginConfig.originAccessIdentity' "
    "failed to satisfy constraint: Member must not be null",
)
_NO_DISTRIBUTION = ("NoSuchDistribution", "The specified distribution does not exist.")
_CLOUDFRONT_ID = re.compile(r"E[A-Z0-9]{8,}")


def _ignore_missing(undo, *codes):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _seconds_left(ctx, cap_s):
    """``cap_s`` clipped to what the runner still grants this check, keeping a minute spare."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _config(caller_ref, comment, bucket_host, oac_id, s3_origin_config):
    return {
        "CallerReference": caller_ref,
        "Comment": comment,
        "Enabled": False,
        "PriceClass": "PriceClass_100",
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "private-bucket",
                    "DomainName": bucket_host,
                    "OriginAccessControlId": oac_id,
                    "S3OriginConfig": s3_origin_config,
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "private-bucket",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


def _ids_with_comment(cloudfront, comment):
    """Ids of every listed distribution whose Comment is ``comment``, across all pages."""
    found, marker = [], None
    while True:
        kw = {"Marker": marker} if marker else {}
        listing = cloudfront.list_distributions(**kw)["DistributionList"]
        found += [d["Id"] for d in listing.get("Items", []) if d.get("Comment") == comment]
        if not listing.get("IsTruncated"):
            return found
        marker = listing["NextMarker"]


def _retire_distribution(cloudfront, dist_id, budget_s):
    """Wait until the disabled distribution is Deployed, then delete it by its current ETag."""
    deadline = time.monotonic() + budget_s
    while True:
        got = cloudfront.get_distribution(Id=dist_id)
        if got["Distribution"]["Status"] == "Deployed":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {got['Distribution']['Status']!r}")
        time.sleep(2)
    cloudfront.delete_distribution(Id=dist_id, IfMatch=got["ETag"])


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateDistribution refuses an OAC S3 origin whose S3OriginConfig omits OriginAccessIdentity.

    Nothing is listed afterwards; the same request with an empty OriginAccessIdentity is accepted
    and GetDistributionConfig reads back the empty identity beside the origin access control id.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_S3OriginConfig.html
    """
    s3 = ctx.client("s3")
    cloudfront = ctx.client("cloudfront")
    # The SDK would refuse the omitted member locally; the request must reach CloudFront.
    raw_cloudfront = ctx.client("cloudfront", config=Config(parameter_validation=False))

    bucket = ctx.unique_name("sim2real-oacomit-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_ignore_missing(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    bucket_host = f"{bucket}.s3.{ctx.region}.amazonaws.com"

    oac_name = ctx.unique_name("sim2real-oacomit-")
    oac = cloudfront.create_origin_access_control(
        OriginAccessControlConfig={
            "Name": oac_name,
            "Description": "sim2real origin access control",
            "SigningProtocol": "sigv4",
            "SigningBehavior": "always",
            "OriginAccessControlOriginType": "s3",
        }
    )
    oac_id = oac["OriginAccessControl"]["Id"]

    def _drop_oac(oid=oac_id):
        etag = cloudfront.get_origin_access_control(Id=oid)["ETag"]
        cloudfront.delete_origin_access_control(Id=oid, IfMatch=etag)

    ctx.on_cleanup(_ignore_missing(_drop_oac, "NoSuchOriginAccessControl"))
    assert _CLOUDFRONT_ID.fullmatch(oac_id), f"OAC id is not a CloudFront id: {len(oac_id)} chars"

    omitted_comment = ctx.unique_name("sim2real-oacomit-refused-")
    try:
        accepted = raw_cloudfront.create_distribution(
            DistributionConfig=_config(omitted_comment, omitted_comment, bucket_host, oac_id, {})
        )
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        stray = accepted["Distribution"]["Id"]
        ctx.on_cleanup(
            _ignore_missing(
                lambda did=stray: _retire_distribution(cloudfront, did, _seconds_left(ctx, 1200.0)),
                "NoSuchDistribution",
            )
        )
        raise AssertionError(
            f"S3OriginConfig without OriginAccessIdentity was accepted: "
            f"{accepted['Distribution']['DistributionConfig']['Origins']!r}"
        )
    assert got == _OMITTED_REFUSAL, f"expected {_OMITTED_REFUSAL!r}, got {got!r}"
    left = _ids_with_comment(cloudfront, omitted_comment)
    assert left == [], f"the refused request left distribution(s) behind: {len(left)} listed"

    kept_comment = ctx.unique_name("sim2real-oacomit-kept-")
    made = cloudfront.create_distribution(
        DistributionConfig=_config(
            kept_comment, kept_comment, bucket_host, oac_id, {"OriginAccessIdentity": ""}
        )
    )
    dist_id = made["Distribution"]["Id"]
    ctx.on_cleanup(
        _ignore_missing(
            lambda did=dist_id: _retire_distribution(cloudfront, did, _seconds_left(ctx, 1200.0)),
            "NoSuchDistribution",
        )
    )
    assert _CLOUDFRONT_ID.fullmatch(dist_id), (
        f"distribution id is not a CloudFront id: {len(dist_id)} chars"
    )

    stored = cloudfront.get_distribution_config(Id=dist_id)["DistributionConfig"]
    origins = stored["Origins"]["Items"]
    seen = [
        (
            o["Id"],
            o["DomainName"],
            o["OriginAccessControlId"],
            o["S3OriginConfig"]["OriginAccessIdentity"],
        )
        for o in origins
    ]
    want = [("private-bucket", bucket_host, oac_id, "")]
    assert seen == want, f"stored origin {seen!r}, expected {want!r}"
    assert (stored["Comment"], stored["Enabled"]) == (kept_comment, False), (
        f"stored Comment/Enabled {(stored['Comment'], stored['Enabled'])!r}"
    )

    _retire_distribution(cloudfront, dist_id, _seconds_left(ctx, 1200.0))
    try:
        cloudfront.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        gone = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError("the deleted distribution still returns its config")
    assert gone == _NO_DISTRIBUTION, f"expected {_NO_DISTRIBUTION!r}, got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
