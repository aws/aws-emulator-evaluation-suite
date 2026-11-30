"""cloudfront-delete-of-a-re-enabled-distribution-is-rejected-until-disabled-again."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudfront-delete-of-a-re-enabled-distribution-is-rejected-until-disabled-again"
GROUP = "distribution-lifecycle"
SERVICES = ["cloudfront", "s3"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log distribution created disabled and then re-enabled refuses DeleteDistribution with
    DistributionNotDisabled: the gate is the current Enabled flag, not how it was created. Disabling
    it again and waiting for Deployed lets the same delete succeed, and the id is then gone.
    """
    cf = ctx.client("cloudfront")
    bucket = _bucket(ctx, "BucketOwnerPreferred")
    config = _config(ctx, bucket, bucket, ctx.unique_name("ref-"),
                     ctx.unique_name("sim2real-cflog-del-"))
    dist_id, etag = _create(ctx, config)

    current = cf.get_distribution_config(Id=dist_id)
    assert current["DistributionConfig"]["Enabled"] is False, "the distribution was created enabled"
    enabled = current["DistributionConfig"]
    enabled["Enabled"] = True
    etag = cf.update_distribution(Id=dist_id, IfMatch=current["ETag"],
                                  DistributionConfig=enabled)["ETag"]

    got = _error(lambda: cf.delete_distribution(Id=dist_id, IfMatch=etag))
    assert got == ("DistributionNotDisabled",
                   "The distribution you are trying to delete has not been disabled."), (
        f"deleting the re-enabled distribution with its current ETag returned {got!r}"
    )
    after = cf.get_distribution(Id=dist_id)
    assert (after["Distribution"]["DistributionConfig"]["Enabled"], after["ETag"]) == (True, etag), (
        f"the refused delete changed the distribution: Enabled "
        f"{after['Distribution']['DistributionConfig']['Enabled']!r}, ETag {after['ETag']!r}"
    )

    # Restore: disable again, wait for the disable to deploy, then the identical delete succeeds.
    disabled = cf.get_distribution_config(Id=dist_id)
    body = disabled["DistributionConfig"]
    body["Enabled"] = False
    cf.update_distribution(Id=dist_id, IfMatch=disabled["ETag"], DistributionConfig=body)
    _poll(lambda: _status(ctx, dist_id), lambda s: s == "Deployed",
          timeout_s=_DEPLOY_DEADLINE_S, interval_s=10.0, description=f"{dist_id} Deployed")
    final_etag = cf.get_distribution(Id=dist_id)["ETag"]
    cf.delete_distribution(Id=dist_id, IfMatch=final_etag)
    got = _error(lambda: cf.get_distribution(Id=dist_id))
    assert got == ("NoSuchDistribution", "The specified distribution does not exist."), (
        f"after the delete GetDistribution returned {got!r}"
    )
    got = _error(lambda: cf.delete_distribution(Id=dist_id, IfMatch=final_etag))
    assert got == ("NoSuchDistribution", "The specified distribution does not exist."), (
        f"a second delete of the gone distribution returned {got!r}"
    )


#: The AWS-managed CachingOptimized cache policy, a global constant every partition ships.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution deploys before it can be deleted (about three minutes), sized for the tail and
#: never asserted as a duration.
_DEPLOY_DEADLINE_S = 900


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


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


def _status(ctx, dist_id: str) -> str:
    try:
        return ctx.client("cloudfront").get_distribution(Id=dist_id)["Distribution"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return "GONE"
        raise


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


def _ids_with_comment(ctx, comment: str) -> list[str]:
    """Every distribution in the account carrying `comment`, paginated."""
    out: list[str] = []
    for page in ctx.client("cloudfront").get_paginator("list_distributions").paginate():
        out += [d["Id"] for d in page["DistributionList"].get("Items") or []
                if d.get("Comment") == comment]
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
