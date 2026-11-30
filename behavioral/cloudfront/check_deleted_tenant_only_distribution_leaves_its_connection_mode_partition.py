"""deleted-tenant-only-distribution-leaves-its-connection-mode-partition."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-tenant-only-distribution-leaves-its-connection-mode-partition"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
#: The longest wait any step takes (a distribution reaching Deployed). Declared > 300 s so the
#: derived per-check and teardown budgets lift; it is a ceiling to fail at, never a latency claim.
_DEPLOYED_DEADLINE_S = 900
#: How long a deleted distribution may take to leave a filtered listing.
_LISTING_DEADLINE_S = 120
#: The managed CachingOptimized cache policy the distribution uses.
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: CloudFront's tenant-parameter syntax: each tenant's TenantPath value is substituted at the edge.
TENANT_ORIGIN_PATH = "/{{TenantPath}}"
_NO_SUCH_DISTRIBUTION = "The specified distribution does not exist."


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a tenant-only distribution removes it from ListDistributionsByConnectionMode's
    tenant-only partition, and a read or an update of the dead id is NoSuchDistribution."""
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    tok = ctx.unique_name("sim2real-cfmt-del-").lower()
    oac_id = _create_oac(ctx, cf, tok)
    dist = _create_distribution(
        ctx, cf, _tenant_only_config(tok, _origin_host(tok, ctx.region), oac_id, enabled=False))
    dist_id = dist["Id"]

    assert dist_id in _ids_by_mode(cf, "tenant-only"), (
        "the new tenant-only distribution is missing from the tenant-only partition"
    )
    config = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]
    etag = _wait_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)

    _poll_until(lambda: _ids_by_mode(cf, "tenant-only"), lambda ids: dist_id not in ids,
                timeout_s=_LISTING_DEADLINE_S, interval_s=5.0,
                description="the deleted distribution leaving the tenant-only partition")
    assert dist_id not in _ids_by_mode(cf, "direct"), "the deleted distribution surfaced in the direct partition"
    code, message = _error(lambda: cf.get_distribution(Id=dist_id))
    assert (code, message) == ("NoSuchDistribution", _NO_SUCH_DISTRIBUTION), (
        f"GetDistribution of the deleted id returned {code!r}: {message!r}"
    )
    code, message = _error(lambda: cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config))
    assert (code, message) == ("NoSuchDistribution", _NO_SUCH_DISTRIBUTION), (
        f"UpdateDistribution of the deleted id returned {code!r}: {message!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _ids_by_mode(cf, mode: str) -> set[str]:
    """Every distribution id in one connection-mode partition, following the marker."""
    ids: set[str] = set()
    kwargs = {"ConnectionMode": mode}
    while True:
        page = cf.list_distributions_by_connection_mode(**kwargs)["DistributionList"]
        ids.update(d["Id"] for d in page.get("Items") or [])
        if not page.get("IsTruncated"):
            return ids
        kwargs["Marker"] = page["NextMarker"]


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s (last: {last!r})")


def _wait_deployed(cf, dist_id: str) -> str:
    """Poll GetDistribution to Status=Deployed and return the ETag read at that moment."""
    holder = {"etag": ""}

    def probe() -> str:
        resp = cf.get_distribution(Id=dist_id)
        holder["etag"] = resp["ETag"]
        return resp["Distribution"]["Status"]

    _poll_until(probe, lambda s: s == "Deployed", timeout_s=_DEPLOYED_DEADLINE_S, interval_s=10.0,
                description=f"distribution {dist_id} reaching Deployed")
    return holder["etag"]


def _retire_distribution(cf, dist_id: str) -> None:
    """Disable if enabled, wait for Deployed, delete; only NoSuchDistribution means gone, else raise."""
    try:
        resp = cf.get_distribution_config(Id=dist_id)
        cfg, etag = resp["DistributionConfig"], resp["ETag"]
        if cfg.get("Enabled"):
            cfg["Enabled"] = False
            cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)
        etag = _wait_deployed(cf, dist_id)
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise


def _create_oac(ctx, cf, name: str) -> str:
    """An S3 origin access control that signs every request with SigV4, with its cleanup."""
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name,
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]

    def _delete() -> None:
        try:
            cf.delete_origin_access_control(
                Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
                raise

    ctx.on_cleanup(_delete)
    return oac_id


def _tenant_only_config(caller_ref: str, origin_host: str, oac_id: str, *, enabled: bool) -> dict:
    """A multi-tenant distribution: tenant-only, one S3 origin keyed by {{TenantPath}}."""
    return {
        "CallerReference": caller_ref,
        "Comment": "sim2real multi-tenant tenant services",
        "Enabled": enabled,
        "ConnectionMode": "tenant-only",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "S3Origin",
            "DomainName": origin_host,
            "OriginPath": TENANT_ORIGIN_PATH,
            "OriginAccessControlId": oac_id,
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "S3Origin",
            "ViewerProtocolPolicy": "redirect-to-https",
            "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"],
                               "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
            "CachePolicyId": CACHING_OPTIMIZED,
            "Compress": True,
        },
        "HttpVersion": "http2",
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True,
                              "MinimumProtocolVersion": "TLSv1.2_2021"},
        "TenantConfig": {"ParameterDefinitions": [{
            "Name": "TenantPath",
            "Definition": {"StringSchema": {"Comment": "S3 keyspace prefix for this tenant",
                                            "Required": True}},
        }]},
    }


def _create_distribution(ctx, cf, config: dict) -> dict:
    """CreateDistributionWithTags with its retirement registered on the very next statement."""
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real-check", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist["Id"]))
    return dist


def _origin_host(name: str, region: str) -> str:
    """An S3 REST origin host. CloudFront never resolves it on the control plane."""
    return f"{name}.s3.{region}.amazonaws.com"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
