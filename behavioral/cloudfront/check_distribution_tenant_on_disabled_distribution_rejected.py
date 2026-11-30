"""distribution-tenant-on-disabled-distribution-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-tenant-on-disabled-distribution-rejected"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
#: The longest wait any step takes (a distribution reaching Deployed). Declared > 300 s so the
#: derived per-check and teardown budgets lift; it is a ceiling to fail at, never a latency claim.
_DEPLOYED_DEADLINE_S = 900
#: The managed CachingOptimized cache policy the estate's distribution uses.
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: CloudFront's tenant-parameter syntax: each tenant's TenantPath value is substituted at the edge.
TENANT_ORIGIN_PATH = "/{{TenantPath}}"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A tenant cannot be associated with a disabled multi-tenant distribution until it is enabled.

    The refusal depends on the PARENT's state, not on anything in the tenant request: the identical
    request is accepted once the distribution is updated to Enabled.
    """
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    tok = ctx.unique_name("sim2real-cfmt-da-").lower()
    oac_id = _create_oac(ctx, cf, tok)
    dist = _create_distribution(
        ctx, cf, _tenant_only_config(tok, _origin_host(tok, ctx.region), oac_id, enabled=False))
    dist_id = dist["Id"]
    request = _tenant_request(dist_id, f"{tok}-onyx", f"onyx-test.{tok}.example.com",
                              tenant_path="onyx-test")

    code, message = _error(lambda: cf.create_distribution_tenant(**request))
    assert (code, message) == ("InvalidAssociation", "The specified multi-tenant distribution is disabled."), (
        f"expected ('InvalidAssociation', 'The specified multi-tenant distribution is disabled.'), "
        f"got {(code, message)!r}"
    )
    assert _tenants_of(cf, dist_id) == [], "the refused tenant must not be listed"

    # Enable the parent; the SAME request must now succeed.
    resp = cf.get_distribution_config(Id=dist_id)
    cfg = resp["DistributionConfig"]
    cfg["Enabled"] = True
    updated = cf.update_distribution(Id=dist_id, IfMatch=resp["ETag"], DistributionConfig=cfg)
    assert updated["Distribution"]["DistributionConfig"]["Enabled"] is True, (
        "the enabling update did not report Enabled"
    )
    tenant = _create_tenant(ctx, cf, request)
    listed = [t["Id"] for t in _tenants_of(cf, dist_id)]
    assert listed == [tenant["Id"]], (
        f"after enabling, the distribution should list {tenant['Id']!r}, got {listed!r}"
    )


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _wait_deployed(cf, dist_id: str) -> str:
    """Poll GetDistribution to Status=Deployed and return the ETag read at that moment.

    MEASURED in a sandbox account: a tenant-only distribution reached Deployed 149-155 s after
    create, and 180 s after the disabling update. The deadline is about five times that.
    """
    holder = {"etag": ""}

    def probe() -> str:
        resp = cf.get_distribution(Id=dist_id)
        holder["etag"] = resp["ETag"]
        return resp["Distribution"]["Status"]

    _poll_until(probe, lambda s: s == "Deployed", timeout_s=_DEPLOYED_DEADLINE_S, interval_s=10.0,
                description=f"distribution {dist_id} reaching Deployed")
    return holder["etag"]


def _retire_distribution(cf, dist_id: str) -> None:
    """Disable if enabled, wait for Deployed, delete. A failed delete raises."""
    try:
        resp = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    cfg, etag = resp["DistributionConfig"], resp["ETag"]
    if cfg.get("Enabled"):
        cfg["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)
    etag = _wait_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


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
    """The estate's multi-tenant distribution: tenant-only, one S3 origin keyed by {{TenantPath}}."""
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
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist["Id"]))
    return dist


def _origin_host(name: str, region: str) -> str:
    """An S3 REST origin host. CloudFront never resolves it on the control plane."""
    return f"{name}.s3.{region}.amazonaws.com"


def _tenant_request(dist_id: str, name: str, domain: str, *, tenant_path: str | None) -> dict:
    """A CreateDistributionTenant request. The self-hosted managed-certificate request is what lets
    a tenant exist without a domain the account controls: MEASURED, the `cloudfront` token host is
    refused with InvalidArgument because the domain does not resolve to CloudFront."""
    req = {
        "DistributionId": dist_id,
        "Name": name,
        "Domains": [{"Domain": domain}],
        "ManagedCertificateRequest": {"ValidationTokenHost": "self-hosted"},
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    }
    if tenant_path is not None:
        req["Parameters"] = [{"Name": "TenantPath", "Value": tenant_path}]
    return req


def _retire_tenant(cf, tenant_id: str) -> None:
    """Disable the tenant, then delete it, retrying the delete on a bounded deadline.

    MEASURED: DeleteDistributionTenant succeeds about a second after the disabling update.
    Registered AFTER the distribution's retirement, so LIFO removes the tenant first, which the
    distribution's delete needs. A failed delete raises; the retryable codes below just mean the
    disable has not propagated to the delete path yet.
    """
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            got = cf.get_distribution_tenant(Identifier=tenant_id)
            if got["DistributionTenant"].get("Enabled"):
                cf.update_distribution_tenant(Id=tenant_id, IfMatch=got["ETag"], Enabled=False)
                continue
            cf.delete_distribution_tenant(Id=tenant_id, IfMatch=got["ETag"])
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "EntityNotFound":
                return
            if code not in ("PreconditionFailed", "ResourceNotDisabled", "IllegalDelete"):
                raise
        time.sleep(10)
    raise AssertionError(
        f"distribution tenant {tenant_id} still present after {_DEPLOYED_DEADLINE_S}s")


def _create_tenant(ctx, cf, request: dict) -> dict:
    tenant = cf.create_distribution_tenant(**request)["DistributionTenant"]
    ctx.on_cleanup(lambda: _retire_tenant(cf, tenant["Id"]))
    return tenant


def _tenants_of(cf, dist_id: str) -> list[dict]:
    out: list[dict] = []
    kwargs = {"AssociationFilter": {"DistributionId": dist_id}}
    while True:
        page = cf.list_distribution_tenants(**kwargs)
        out.extend(page.get("DistributionTenantList") or [])
        if not page.get("NextMarker"):
            return out
        kwargs["Marker"] = page["NextMarker"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
