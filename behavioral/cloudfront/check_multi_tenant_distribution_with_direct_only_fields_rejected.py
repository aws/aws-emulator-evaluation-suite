"""multi-tenant-distribution-with-direct-only-fields-rejected."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multi-tenant-distribution-with-direct-only-fields-rejected"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
#: Ceiling for a distribution reaching Deployed; a bound to fail at, not a latency claim.
_DEPLOYED_DEADLINE_S = 900
#: The managed CachingOptimized cache policy.
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: CloudFront's tenant-parameter syntax: each tenant's TenantPath value is substituted at the edge.
TENANT_ORIGIN_PATH = "/{{TenantPath}}"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A tenant-only distribution refuses ForwardedValues and IsIPV6Enabled with InvalidArgument,
    a connection-mode rule the model does not express; the unbroken config is accepted."""
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    tok = ctx.unique_name("sim2real-cfmt-df-").lower()
    oac_id = _create_oac(ctx, cf, tok)
    host = _origin_host(tok, ctx.region)

    legacy = _tenant_only_config(f"{tok}-legacy", host, oac_id, enabled=False)
    legacy["Comment"] = f"{tok} legacy"
    behavior = legacy["DefaultCacheBehavior"]
    behavior.pop("CachePolicyId")
    behavior["ForwardedValues"] = {"QueryString": False, "Cookies": {"Forward": "none"}}
    behavior["MinTTL"] = 0
    code, message = _error(lambda: cf.create_distribution(DistributionConfig=legacy))
    assert code == "InvalidArgument", (
        f"ForwardedValues on a tenant-only distribution was refused with {code!r}, expected "
        f"'InvalidArgument'"
    )
    expected = "You can't specify the ForwardedValues field for a multi-tenant distribution."
    assert message == expected, f"the ForwardedValues refusal says {message!r}, expected {expected!r}"

    ipv6 = _tenant_only_config(f"{tok}-ipv6", host, oac_id, enabled=False)
    ipv6["Comment"] = f"{tok} ipv6"
    ipv6["IsIPV6Enabled"] = True
    code, message = _error(lambda: cf.create_distribution(DistributionConfig=ipv6))
    assert code == "InvalidArgument", (
        f"IsIPV6Enabled on a tenant-only distribution was refused with {code!r}, expected "
        f"'InvalidArgument'"
    )
    expected = "You can't specify the IsIPV6Enabled field for a multi-tenant distribution."
    assert message == expected, f"the IsIPV6Enabled refusal says {message!r}, expected {expected!r}"

    control = _tenant_only_config(f"{tok}-control", host, oac_id, enabled=False)
    control["Comment"] = f"{tok} control"
    dist = _create_distribution(ctx, cf, control)
    assert dist["DistributionConfig"].get("ConnectionMode") == "tenant-only", (
        f"the control distribution reports {dist['DistributionConfig'].get('ConnectionMode')!r}"
    )
    # Effect absent: neither refused config left a distribution in either partition.
    for comment in (legacy["Comment"], ipv6["Comment"]):
        assert _modes_holding(cf, comment) == [], (
            f"a refused create left a distribution commented {comment!r}"
        )
    assert _modes_holding(cf, control["Comment"]) == ["tenant-only"], (
        "the control distribution is not listed in exactly the tenant-only partition"
    )


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s (last: {last!r})")


def _error(fn) -> tuple[str, str]:
    """Return the AWS error (code, message) fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _wait_deployed(cf, dist_id: str) -> str:
    """Poll GetDistribution to Status=Deployed and return the ETag read at that moment.

    A tenant-only distribution takes roughly 150-180 s to deploy; the deadline is about five times that.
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
    """Disable if enabled, wait for Deployed, delete; a failure raises."""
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
    """A tenant-only distribution config with one S3 origin keyed by {{TenantPath}}."""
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
    dist = cf.create_distribution(DistributionConfig=config)["Distribution"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist["Id"]))
    return dist


def _origin_host(name: str, region: str) -> str:
    """An S3 REST origin host. CloudFront never resolves it on the control plane."""
    return f"{name}.s3.{region}.amazonaws.com"


def _modes_holding(cf, comment: str) -> list[str]:
    """Which connection-mode partitions hold a distribution carrying this run's unique comment."""
    found: list[str] = []
    for mode in ("tenant-only", "direct"):
        kwargs = {"ConnectionMode": mode}
        while True:
            page = cf.list_distributions_by_connection_mode(**kwargs)["DistributionList"]
            found += [mode for d in page.get("Items") or [] if d.get("Comment") == comment]
            if not page.get("IsTruncated"):
                break
            kwargs["Marker"] = page["NextMarker"]
    return found


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
