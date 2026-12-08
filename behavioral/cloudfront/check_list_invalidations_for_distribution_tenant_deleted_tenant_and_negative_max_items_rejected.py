"""list-invalidations-for-distribution-tenant-deleted-tenant-and-negative-max-items-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-invalidations-for-distribution-tenant-deleted-tenant-and-negative-max-items-rejected"
GROUP = "validation"
SERVICES = ["cloudfront"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, floor_s: float = 60.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 120.0)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _gone(read, code: str) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _origin_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cfinverr-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _cache_policy(ctx, cf) -> str:
    created = cf.create_cache_policy(
        CachePolicyConfig={
            "Name": ctx.unique_name("sim2real-cfinverr-cp-")[:128],
            "MinTTL": 0,
            "DefaultTTL": 0,
            "MaxTTL": 0,
            "ParametersInCacheKeyAndForwardedToOrigin": {
                "EnableAcceptEncodingGzip": False,
                "HeadersConfig": {"HeaderBehavior": "none"},
                "CookiesConfig": {"CookieBehavior": "none"},
                "QueryStringsConfig": {"QueryStringBehavior": "none"},
            },
        }
    )
    policy_id = created["CachePolicy"]["Id"]

    def _delete() -> None:
        etag = cf.get_cache_policy(Id=policy_id)["ETag"]
        cf.delete_cache_policy(Id=policy_id, IfMatch=etag)

    ctx.on_cleanup(_teardown(_delete, "NoSuchCachePolicy"))
    return policy_id


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Disable the distribution, wait for that to deploy, delete it and wait until it is gone."""
    deployed = lambda r: r["Distribution"]["Status"] == "Deployed"  # noqa: E731
    got = _until(ctx, lambda: cf.get_distribution(Id=dist_id), deployed, "distribution deploy")
    config = got["Distribution"]["DistributionConfig"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=config)
        got = _until(ctx, lambda: cf.get_distribution(Id=dist_id), deployed, "disable deploy")
    cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
    _until(
        ctx,
        lambda: _gone(lambda: cf.get_distribution(Id=dist_id), "NoSuchDistribution"),
        bool,
        "the distribution reading NoSuchDistribution",
    )


def _retire_tenant(ctx, cf, tenant_id: str) -> None:
    got = _until(
        ctx,
        lambda: cf.get_distribution_tenant(Identifier=tenant_id),
        lambda r: r["DistributionTenant"]["Status"] == "Deployed",
        "tenant deploy",
    )
    cf.delete_distribution_tenant(Id=tenant_id, IfMatch=got["ETag"])
    _until(
        ctx,
        lambda: _gone(lambda: cf.get_distribution_tenant(Identifier=tenant_id), "EntityNotFound"),
        bool,
        "the tenant reading EntityNotFound",
    )


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListInvalidationsForDistributionTenant refuses MaxItems=-1 with 400 InvalidArgument beside an
    accepted MaxItems=1, and answers 404 EntityNotFound once its own tenant is deleted."""
    cf = ctx.client("cloudfront")
    origin = _origin_bucket(ctx)
    policy_id = _cache_policy(ctx, cf)

    created = cf.create_distribution_with_tags(
        DistributionConfigWithTags={
            "DistributionConfig": {
                "CallerReference": ctx.unique_name("sim2real-cfinverr-"),
                "Comment": "tenant invalidation listing refusals",
                "Enabled": True,
                "ConnectionMode": "tenant-only",
                "TenantConfig": {"ParameterDefinitions": []},
                "Origins": {
                    "Quantity": 1,
                    "Items": [
                        {
                            "Id": "own-bucket",
                            "DomainName": origin,
                            "S3OriginConfig": {"OriginAccessIdentity": ""},
                        }
                    ],
                },
                "DefaultCacheBehavior": {
                    "TargetOriginId": "own-bucket",
                    "ViewerProtocolPolicy": "https-only",
                    "CachePolicyId": policy_id,
                },
            },
            "Tags": {"Items": [_TAG]},
        }
    )
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _retire_distribution(ctx, cf, dist_id), "NoSuchDistribution")
    )
    assert re.fullmatch(r"E[0-9A-Z]{8,}", dist_id), (
        f"distribution id of length {len(dist_id)} is not E[0-9A-Z]+"
    )

    label = re.sub(r"[^a-z0-9]", "", ctx.unique_name("t").lower())[-12:]
    tenant = cf.create_distribution_tenant(
        DistributionId=dist_id,
        Name=ctx.unique_name("sim2real-cfinverr-tn-")[:100],
        Domains=[{"Domain": f"tenant.{label}.example.com"}],
        Enabled=False,
        # A self-hosted certificate request lets the tenant hold a domain the account does not control.
        ManagedCertificateRequest={"ValidationTokenHost": "self-hosted"},
        Tags={"Items": [_TAG]},
    )["DistributionTenant"]
    tenant_id = tenant["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire_tenant(ctx, cf, tenant_id), "EntityNotFound"))
    assert re.fullmatch(r"[A-Za-z0-9_-]{8,64}", tenant_id), (
        f"tenant id of length {len(tenant_id)} is not [A-Za-z0-9_-]{{8,64}}"
    )

    control = cf.list_invalidations_for_distribution_tenant(Id=tenant_id, MaxItems=1)
    listing = control["InvalidationList"]
    assert listing["MaxItems"] == 1 and listing["Quantity"] == 0, (
        f"a fresh tenant listed MaxItems={listing['MaxItems']!r} Quantity={listing['Quantity']!r}"
    )
    assert listing["IsTruncated"] is False, f"empty listing IsTruncated={listing['IsTruncated']!r}"

    got = _refusal(lambda: cf.list_invalidations_for_distribution_tenant(Id=tenant_id, MaxItems=-1))
    assert got == ("InvalidArgument", "MaxItems must be a non-zero positive integer.", 400), (
        f"MaxItems=-1 answered {got!r}"
    )

    _retire_tenant(ctx, cf, tenant_id)
    got = _refusal(lambda: cf.list_invalidations_for_distribution_tenant(Id=tenant_id, MaxItems=1))
    assert got == ("EntityNotFound", "The specified distribution tenant doesn't exist.", 404), (
        f"listing a deleted tenant's invalidations answered {got!r}"
    )
    got = _refusal(
        lambda: cf.create_invalidation_for_distribution_tenant(
            Id=tenant_id,
            InvalidationBatch={
                "CallerReference": ctx.unique_name("sim2real-cfinverr-ref-"),
                "Paths": {"Quantity": 1, "Items": ["/gone/*"]},
            },
        )
    )
    assert got == ("EntityNotFound", "The specified distribution tenant doesn't exist.", 404), (
        f"invalidating through a deleted tenant answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
