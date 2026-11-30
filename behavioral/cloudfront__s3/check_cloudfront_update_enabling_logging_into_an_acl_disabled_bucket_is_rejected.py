"""cloudfront-update-enabling-logging-into-an-acl-disabled-bucket-is-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudfront-update-enabling-logging-into-an-acl-disabled-bucket-is-rejected"
GROUP = "distribution-lifecycle"
SERVICES = ["cloudfront", "s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDistribution that turns standard logging on into a BucketOwnerEnforced bucket is refused
    with InvalidArgument and leaves logging off under the same ETag; the identical update naming a
    BucketOwnerPreferred bucket succeeds, so turning logging on later is validated like a create.
    """
    cf = ctx.client("cloudfront")
    enforced = _bucket(ctx, "BucketOwnerEnforced")
    preferred = _bucket(ctx, "BucketOwnerPreferred")
    dist_id, _ = _create(ctx, _config(ctx, preferred, None, ctx.unique_name("ref-"),
                                      ctx.unique_name("sim2real-cflog-upd-")))

    current = cf.get_distribution_config(Id=dist_id)
    etag = current["ETag"]
    assert current["DistributionConfig"]["Logging"]["Enabled"] is False, (
        "the distribution was created with logging on"
    )

    def logging_into(bucket: str) -> dict:
        body = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]
        body["Logging"] = {"Enabled": True, "IncludeCookies": False,
                           "Bucket": f"{bucket}.s3.amazonaws.com", "Prefix": "cf/"}
        return body

    got = _error(lambda: cf.update_distribution(Id=dist_id, IfMatch=etag,
                                                DistributionConfig=logging_into(enforced)))
    want = ("InvalidArgument", "The S3 bucket that you specified for CloudFront logs does not "
            f"enable ACL access: {enforced}.s3.amazonaws.com")
    assert got == want, f"the update logging into an ACL-disabled bucket returned {got!r}, expected {want!r}"
    after = cf.get_distribution_config(Id=dist_id)
    assert (after["ETag"], after["DistributionConfig"]["Logging"]["Enabled"]) == (etag, False), (
        f"the refused update changed the distribution: ETag {after['ETag']!r}, logging "
        f"{after['DistributionConfig']['Logging']!r}"
    )

    cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=logging_into(preferred))
    logging = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["Logging"]
    want_logging = {"Enabled": True, "IncludeCookies": False,
                    "Bucket": f"{preferred}.s3.amazonaws.com", "Prefix": "cf/"}
    assert logging == want_logging, (
        f"after the accepted update the stored logging is {logging!r}, expected {want_logging!r}"
    )


#: The AWS-managed CachingOptimized cache policy, a global constant every partition ships.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution deploys before it can be deleted (about three minutes), sized for the tail and
#: never asserted as a duration.
_DEPLOY_DEADLINE_S = 900


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises. RAISES when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _bucket(ctx, ownership: str) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cflog-").lower()
    kwargs = {"ObjectOwnership": ownership}
    # us-east-1 is named for S3's region-pinned legacy default: it alone REJECTS an explicit
    # LocationConstraint, so the region is read from ctx and only that one value is special-cased.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(ctx, bucket: str) -> None:
    """Empty and delete the bucket; only NoSuchBucket means it is already gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _config(ctx, origin_bucket: str, log_bucket: str | None, ref: str, comment: str) -> dict:
    """A DISABLED distribution over `origin_bucket`, logging to `log_bucket` (None: logging off)."""
    logging = ({"Enabled": True, "IncludeCookies": False,
                "Bucket": f"{log_bucket}.s3.amazonaws.com", "Prefix": "cf/"} if log_bucket else
               {"Enabled": False, "IncludeCookies": False, "Bucket": "", "Prefix": ""})
    return {
        "CallerReference": ref,
        "Comment": comment,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "log-bucket-origin",
            "DomainName": f"{origin_bucket}.s3.{ctx.region}.amazonaws.com",
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "log-bucket-origin",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_OPTIMIZED,
        },
        "Logging": logging,
    }


def _delete_distribution(ctx, dist_id: str) -> None:
    """Disable if enabled, wait for Deployed, delete with the current ETag; raises if it survives."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOY_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            got = cf.get_distribution(Id=dist_id)
            cfg = got["Distribution"]["DistributionConfig"]
            if cfg["Enabled"]:
                cfg["Enabled"] = False
                cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=cfg)
            elif got["Distribution"]["Status"] == "Deployed":
                cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchDistribution":
                return
            # A concurrent change rotated the ETag, or the disable has not deployed yet: retry.
            if code not in ("DistributionNotDisabled", "PreconditionFailed"):
                raise
        time.sleep(10)
    raise AssertionError(f"distribution {dist_id} not deleted within {_DEPLOY_DEADLINE_S}s")


def _create(ctx, config: dict) -> tuple[str, str]:
    """create_distribution, with the delete registered on the id the instant it exists."""
    resp = ctx.client("cloudfront").create_distribution(DistributionConfig=config)
    dist_id = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, dist_id))
    return dist_id, resp["ETag"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
