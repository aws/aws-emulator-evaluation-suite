"""never-enabled-distribution-delete-while-deploying-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "never-enabled-distribution-delete-while-deploying-rejected"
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


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c4")
def run(ctx) -> None:
    """A distribution created disabled still refuses deletion until its first deployment finishes.

    `Enabled: false` is not the whole precondition for DeleteDistribution: the create itself must
    reach Deployed before delete is legal, even though the config was never enabled.
    """
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    tok = ctx.unique_name("sim2real-cfmt-nd-").lower()
    oac_id = _create_oac(ctx, cf, tok)
    created = cf.create_distribution(DistributionConfig=_tenant_only_config(
        tok, _origin_host(tok, ctx.region), oac_id, enabled=False))
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist_id))
    assert created["Distribution"]["DistributionConfig"]["Enabled"] is False, "created enabled"

    code, message = _error(lambda: cf.delete_distribution(Id=dist_id, IfMatch=created["ETag"]))
    assert (code, message) == (
        "DistributionNotDisabled",
        "The distribution you are trying to delete has not been disabled.",
    ), (
        f"deleting a never-enabled distribution before its first deployment was refused with "
        f"({code!r}, {message!r})"
    )
    still = cf.get_distribution(Id=dist_id)["Distribution"]["Id"]
    assert still == dist_id, f"the refused delete removed {dist_id!r}"

    etag = _wait_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)
    gone = _poll_until(lambda: _get_status(cf, dist_id), lambda r: r[0] == "NoSuchDistribution",
                       timeout_s=120, description=f"{dist_id} to stop resolving")
    assert gone == ("NoSuchDistribution", "The specified distribution does not exist."), (
        f"{dist_id} still resolves after its delete: {gone!r}"
    )


def _get_status(cf, dist_id: str) -> tuple[str, str]:
    try:
        cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    return "<succeeded>", ""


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
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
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
    """Disable if enabled, wait for Deployed, delete. A failed delete raises.

    Only NoSuchDistribution means it is already gone.
    """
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
    try:
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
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


def _origin_host(name: str, region: str) -> str:
    """An S3 REST origin host. CloudFront never resolves it on the control plane."""
    return f"{name}.s3.{region}.amazonaws.com"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
