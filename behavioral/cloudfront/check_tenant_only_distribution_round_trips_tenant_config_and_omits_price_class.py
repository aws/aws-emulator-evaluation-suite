"""tenant-only-distribution-round-trips-tenant-config-and-omits-price-class."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-only-distribution-round-trips-tenant-config-and-omits-price-class"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
#: The longest wait any step takes (a distribution reaching Deployed). Declared > 300 s so the
#: derived per-check and teardown budgets lift; it is a ceiling to fail at, never a latency claim.
_DEPLOYED_DEADLINE_S = 900
#: The managed CachingOptimized cache policy.
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: CloudFront's tenant-parameter syntax: each tenant's TenantPath value is substituted at the edge.
TENANT_ORIGIN_PATH = "/{{TenantPath}}"


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """GetDistribution on a tenant-only distribution returns its connection mode, tenant parameters
    and templated origin path as declared, and omits direct-mode fields (PriceClass, IsIPV6Enabled).
    """
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    tok = ctx.unique_name("sim2real-cfmt-rt-").lower()
    oac_id = _create_oac(ctx, cf, tok)
    # Created disabled: only the configuration is under test.
    declared = _tenant_only_config(tok, _origin_host(tok, ctx.region), oac_id, enabled=False)
    dist = _create_distribution(ctx, cf, declared)

    got = cf.get_distribution(Id=dist["Id"])["Distribution"]
    cfg = got["DistributionConfig"]

    assert cfg.get("ConnectionMode") == "tenant-only", (
        f"ConnectionMode reads {cfg.get('ConnectionMode')!r}, declared 'tenant-only'"
    )
    assert cfg.get("TenantConfig") == declared["TenantConfig"], (
        f"TenantConfig reads {cfg.get('TenantConfig')!r}, declared {declared['TenantConfig']!r}"
    )
    origins = cfg["Origins"]["Items"]
    assert len(origins) == 1, f"expected exactly one origin, got {origins!r}"
    origin = origins[0]
    assert origin.get("OriginPath") == TENANT_ORIGIN_PATH, (
        f"the templated origin path reads {origin.get('OriginPath')!r}, declared "
        f"{TENANT_ORIGIN_PATH!r}"
    )
    assert origin.get("OriginAccessControlId") == oac_id, (
        f"the origin's OAC reads {origin.get('OriginAccessControlId')!r}, attached {oac_id!r}"
    )
    assert origin.get("S3OriginConfig", {}).get("OriginAccessIdentity") == "", (
        f"an OAC origin must carry an empty legacy OAI, got {origin.get('S3OriginConfig')!r}"
    )
    tls = cfg["ViewerCertificate"].get("MinimumProtocolVersion")
    assert tls == "TLSv1.2_2021", f"MinimumProtocolVersion reads {tls!r}, declared 'TLSv1.2_2021'"
    geo = cfg["Restrictions"]["GeoRestriction"]
    assert (geo.get("RestrictionType"), geo.get("Quantity")) == ("none", 0), (
        f"an omitted geo restriction should default to none/0, got {geo!r}"
    )
    # The omissions: a multi-tenant distribution has no price class and no IPv6 flag of its own.
    leaked = sorted(k for k in ("PriceClass", "IsIPV6Enabled", "Aliases") if k in cfg)
    assert leaked == [], (
        f"a tenant-only distribution reports direct-mode fields {leaked!r}: "
        f"{ {k: cfg[k] for k in leaked}!r}"
    )
    assert got.get("DomainName") == "-", (
        f"a tenant-only distribution is reached only through its tenants' domains and reports "
        f"DomainName '-'; got {got.get('DomainName')!r}"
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _wait_deployed(cf, dist_id: str) -> str:
    """Poll GetDistribution to Status=Deployed and return the ETag read at that moment.

    A tenant-only distribution reaches Deployed ~150-180 s after a change; the deadline is ~5x that.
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
    """Disable if enabled, wait for Deployed, delete. A failure raises: the id is server-minted, so
    a distribution left behind is invisible to a name-prefix search."""
    try:
        resp = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchDistribution",):
            raise RuntimeError(f"distribution {dist_id}: {exc}") from exc
        return
    try:
        cfg, etag = resp["DistributionConfig"], resp["ETag"]
        if cfg.get("Enabled"):
            cfg["Enabled"] = False
            cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)
        etag = _wait_deployed(cf, dist_id)
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("NoSuchDistribution",)
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(
                f"distribution {dist_id}: {type(exc).__name__}: {exc}"
            ) from exc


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
                raise RuntimeError(f"origin access control {oac_id}: {exc}") from exc

    ctx.on_cleanup(_delete)
    return oac_id


def _tenant_only_config(caller_ref: str, origin_host: str, oac_id: str, *, enabled: bool) -> dict:
    """A multi-tenant distribution config: tenant-only, one S3 origin keyed by {{TenantPath}}."""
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
    """CreateDistribution with its retirement registered on the very next statement."""
    dist = cf.create_distribution(DistributionConfig=config)["Distribution"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist["Id"]))
    return dist


def _origin_host(name: str, region: str) -> str:
    """An S3 REST origin host. CloudFront never resolves it on the control plane."""
    return f"{name}.s3.{region}.amazonaws.com"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
