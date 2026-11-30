"""cloudfront-standard-logging-grants-awslogsdelivery-full-control-on-the-bucket."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudfront-standard-logging-grants-awslogsdelivery-full-control-on-the-bucket"
GROUP = "standard-logging"
SERVICES = ["cloudfront", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Creating a distribution with standard logging ADDS a FULL_CONTROL grant for the
    awslogsdelivery canonical user to the log bucket's ACL, and keeps the owner's grant.
    """
    s3 = ctx.client("s3")
    cf = ctx.client("cloudfront")
    bucket = _bucket(ctx, "BucketOwnerPreferred")
    before = s3.get_bucket_acl(Bucket=bucket)
    owner = before["Owner"]["ID"]
    grants_before = sorted((g["Grantee"].get("ID"), g["Permission"]) for g in before["Grants"])
    assert grants_before == [(owner, "FULL_CONTROL")], (
        f"a fresh bucket should grant only its owner, it grants {grants_before!r}"
    )

    dist_id, _ = _create(ctx, _config(ctx, bucket, bucket, ctx.unique_name("ref-"),
                                      ctx.unique_name("sim2real-cflog-grant-")))
    logging = cf.get_distribution(Id=dist_id)["Distribution"]["DistributionConfig"]["Logging"]
    assert logging["Enabled"] is True, f"the created distribution's logging is {logging!r}"

    after = _poll(
        lambda: sorted((g["Grantee"].get("ID"), g["Permission"])
                       for g in s3.get_bucket_acl(Bucket=bucket)["Grants"]),
        lambda gs: (_AWSLOGSDELIVERY, "FULL_CONTROL") in gs,
        timeout_s=60.0, interval_s=2.0, description="the awslogsdelivery grant to appear")
    assert after == sorted([(owner, "FULL_CONTROL"), (_AWSLOGSDELIVERY, "FULL_CONTROL")]), (
        f"after enabling logging the bucket grants {after!r}; expected the owner plus "
        f"awslogsdelivery, nothing else"
    )


#: The canonical user ID of the `awslogsdelivery` account that CloudFront standard logging grants
#: FULL_CONTROL on the log bucket. A documented AWS constant, not an account id.
_AWSLOGSDELIVERY = "c4c1ede66af53448b93c283ce9448c4ba468c9432aa01d700d3878632f77d2d0"

#: The AWS-managed CachingOptimized cache policy, a global constant every partition ships.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution deploys (~170-180 s) before it can be deleted; sized for the tail and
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _bucket(ctx, ownership: str) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cflog-").lower()
    kwargs = {"ObjectOwnership": ownership}
    # us-east-1 is S3's original default region: it alone REJECTS an explicit LocationConstraint,
    # so the region is read from ctx and only that one value is special-cased.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchBucket",):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _config(ctx, origin_bucket: str, log_bucket: str, ref: str, comment: str) -> dict:
    """A DISABLED distribution logging to `log_bucket`: it never serves, and it deletes after one
    deploy cycle instead of a disable-then-deploy cycle."""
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
        "Logging": {"Enabled": True, "IncludeCookies": False,
                    "Bucket": f"{log_bucket}.s3.amazonaws.com", "Prefix": "cf/"},
    }


def _status(ctx, dist_id: str) -> str:
    try:
        return ctx.client("cloudfront").get_distribution(Id=dist_id)["Distribution"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return "GONE"
        raise


def _delete_distribution(ctx, dist_id: str) -> str:
    """Wait for Deployed, then delete with the current ETag. Returns the final status probe."""
    cf = ctx.client("cloudfront")
    status = _poll(lambda: _status(ctx, dist_id), lambda s: s in ("Deployed", "GONE"),
                   timeout_s=_DEPLOY_DEADLINE_S, interval_s=10.0,
                   description=f"distribution {dist_id} Deployed")
    if status == "GONE":
        return status
    etag = cf.get_distribution(Id=dist_id)["ETag"]
    cf.delete_distribution(Id=dist_id, IfMatch=etag)
    return _poll(lambda: _status(ctx, dist_id), lambda s: s == "GONE", timeout_s=120.0,
                 interval_s=3.0, description=f"distribution {dist_id} deleted")


def _distribution_net(ctx, dist_id: str) -> None:
    """The on_cleanup slot: same body as the graded delete; a distribution left behind raises."""
    try:
        if _delete_distribution(ctx, dist_id) != "GONE":
            raise RuntimeError(f"distribution {dist_id} still answers")
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("NoSuchDistribution",)
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(
                f"distribution {dist_id}: {type(exc).__name__}: {exc}"
            ) from exc


def _create(ctx, config: dict) -> tuple[str, str]:
    """create_distribution, with the net registered on the id the instant it exists."""
    resp = ctx.client("cloudfront").create_distribution(DistributionConfig=config)
    dist_id = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _distribution_net(ctx, dist_id))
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
