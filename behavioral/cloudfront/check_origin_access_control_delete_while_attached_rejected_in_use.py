"""origin-access-control-delete-while-attached-rejected-in-use."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-access-control-delete-while-attached-rejected-in-use"
GROUP = "origin-access-control"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
#: The longest wait any step takes (a distribution reaching Deployed). Declared > 300 s so the
#: derived per-check and teardown budgets lift; it is a ceiling to fail at, never a latency claim.
_DEPLOYED_DEADLINE_S = 900
#: The managed CachingOptimized cache policy this distribution uses.
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: CloudFront's tenant-parameter syntax: each tenant's TenantPath value is substituted at the edge.
TENANT_ORIGIN_PATH = "/{{TenantPath}}"
_OAC_IN_USE_MESSAGE = "The CloudFront origin access control is still being used."
_NO_SUCH_OAC_MESSAGE = "The specified origin access control does not exist."


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A distribution's origin reference blocks its OAC's delete even when the distribution is
    tenant-only, disabled and has zero tenants; deleting the distribution releases it for the
    identical delete to succeed.
    """
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    tok = ctx.unique_name("sim2real-cfmt-iu-").lower()
    oac_id = _create_oac(ctx, cf, tok)
    dist = _create_distribution(
        ctx, cf, _tenant_only_config(tok, _origin_host(tok, ctx.region), oac_id, enabled=False))

    tenants = cf.list_distribution_tenants(
        AssociationFilter={"DistributionId": dist["Id"]})["DistributionTenantList"]
    assert tenants == [], f"a freshly created distribution should have no tenants yet, got {tenants!r}"

    etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
    code, message = _error(lambda: cf.delete_origin_access_control(Id=oac_id, IfMatch=etag))
    assert code == "OriginAccessControlInUse", (
        f"deleting an attached OAC was refused with {code!r}, expected 'OriginAccessControlInUse'"
    )
    assert message == _OAC_IN_USE_MESSAGE, f"expected message {_OAC_IN_USE_MESSAGE!r}, got {message!r}"

    after = cf.get_origin_access_control(Id=oac_id)
    assert after["ETag"] == etag, (
        f"the OAC's ETag changed from {etag!r} to {after['ETag']!r} despite the refused delete"
    )
    name = after["OriginAccessControl"]["OriginAccessControlConfig"]["Name"]
    assert name == tok, f"the refused delete changed the OAC: name now {name!r}"

    # Release the reference, then the same delete must succeed.
    cf.delete_distribution(Id=dist["Id"], IfMatch=_wait_deployed(cf, dist["Id"]))
    _delete_once_released(cf, oac_id, timeout_s=300, interval_s=10.0)
    final_code, final_message = _get(cf, oac_id)
    assert final_code == "NoSuchOriginAccessControl", f"{oac_id} still resolves, got {final_code!r}"
    assert final_message == _NO_SUCH_OAC_MESSAGE, (
        f"expected message {_NO_SUCH_OAC_MESSAGE!r}, got {final_message!r}"
    )


def _delete_once_released(cf, oac_id: str, *, timeout_s: float, interval_s: float) -> None:
    """Retry DeleteOriginAccessControl while it is refused as in-use; any other outcome stops at once."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            cf.delete_origin_access_control(
                Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])
            return
        except ClientError as exc:
            error = exc.response["Error"]
            code, message = error["Code"], error.get("Message", "")
            if code != "OriginAccessControlInUse" or message != _OAC_IN_USE_MESSAGE:
                raise AssertionError(
                    f"deleting the released OAC failed with {code!r}: {message!r}"
                ) from exc
        if time.monotonic() > deadline:
            raise AssertionError(f"the OAC reference to release not met within {timeout_s}s")
        time.sleep(interval_s)


def _get(cf, oac_id: str):
    """(code, message) of GetOriginAccessControl's ClientError; raises on unexpected success."""
    try:
        result = cf.get_origin_access_control(Id=oac_id)
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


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


def _error(fn):
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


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

    The id is server-minted.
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
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)["ETag"]
    etag = _wait_deployed(cf, dist_id)
    try:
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
    """A tenant-only multi-tenant distribution: one S3 origin keyed by {{TenantPath}}."""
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
    """CreateDistributionWithTags, tagged for cleanup, with its retirement registered next."""
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist["Id"]))
    return dist


def _origin_host(name: str, region: str) -> str:
    """An S3 REST origin host. CloudFront never resolves it on the control plane."""
    return f"{name}.s3.{region}.amazonaws.com"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
