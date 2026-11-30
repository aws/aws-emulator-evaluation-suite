"""invalidation-paths-are-deduplicated-and-returned-as-a-set."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalidation-paths-are-deduplicated-and-returned-as-a-set"
GROUP = "invalidation"
SERVICES = ["cloudfront"]

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A batch naming a path twice is stored once (Quantity 4 sent, 3 stored) as an unordered set,
    and CreateInvalidation and a later GetInvalidation agree on that deduplicated set.
    """
    cf = ctx.client("cloudfront")
    did = _new_distribution(ctx)["Distribution"]["Id"]
    sent = ["/page1.html", "/images/*", "/index.html", "/page1.html"]
    want = {"/page1.html", "/images/*", "/index.html"}

    inv = _invalidate(cf, did, sent, ctx.unique_name("sim2real-inv-"))["Invalidation"]
    paths = inv["InvalidationBatch"]["Paths"]
    assert paths["Quantity"] == 3, f"sent 4 paths with one duplicate; stored Quantity is {paths['Quantity']!r}"
    assert len(paths["Items"]) == 3 and set(paths["Items"]) == want, (
        f"stored paths {paths['Items']!r}, expected the set {sorted(want)!r}"
    )

    read = cf.get_invalidation(DistributionId=did, Id=inv["Id"])["Invalidation"]
    got = read["InvalidationBatch"]["Paths"]
    assert got["Quantity"] == 3 and set(got["Items"]) == want, (
        f"GetInvalidation reports {got!r}, expected Quantity 3 over {sorted(want)!r}"
    )


#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed,
#: which takes minutes; declaring it here also lifts the per-check and cleanup budgets.
_DEPLOYED_DEADLINE_S = 900
#: An invalidation typically completes in 15-21 s; the deadline covers the tail.
_INVALIDATION_DEADLINE_S = 300


def _new_distribution(ctx, *, enabled: bool = False, caller_reference: str | None = None) -> dict:
    """Create a disabled distribution in front of a reserved-domain custom origin; register teardown.

    Disabled: an invalidation does not need the distribution to serve, and teardown skips disabling.
    """
    cf = ctx.client("cloudfront")
    ref = caller_reference or ctx.unique_name("sim2real-cf-")
    resp = cf.create_distribution(DistributionConfig=_distribution_config(ref, enabled))
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    return resp


def _distribution_config(ref: str, enabled: bool) -> dict:
    return {
        "CallerReference": ref,
        "Comment": "sim2real invalidate-cloudfront-cache",
        "Enabled": enabled,
        "DefaultRootObject": "index.html",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "site",
            "DomainName": "example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "site",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_OPTIMIZED,
        },
    }


def _delete_distribution(ctx, did: str) -> None:
    """Disable (if needed), wait for the change to deploy, delete. A failure raises."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    try:
        while True:
            try:
                got = cf.get_distribution(Id=did)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NoSuchDistribution":
                    return
                raise
            dist = got["Distribution"]
            if dist["DistributionConfig"]["Enabled"]:
                cfg = cf.get_distribution_config(Id=did)
                body = cfg["DistributionConfig"]
                body["Enabled"] = False
                cf.update_distribution(Id=did, DistributionConfig=body, IfMatch=cfg["ETag"])
            elif dist["Status"] == "Deployed":
                cf.delete_distribution(Id=did, IfMatch=got["ETag"])
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f"cloudfront distribution {did} not deletable within "
                                   f"{_DEPLOYED_DEADLINE_S}s (status {dist['Status']!r})")
            time.sleep(10)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchDistribution",):
            raise RuntimeError(
                f"cloudfront distribution {did}: {type(exc).__name__}: {exc}"
            ) from exc


def _invalidate(cf, did: str, paths: list[str], ref: str, quantity: int | None = None) -> dict:
    resp = cf.create_invalidation(DistributionId=did, InvalidationBatch={
        "Paths": {"Quantity": len(paths) if quantity is None else quantity, "Items": paths},
        "CallerReference": ref,
    })
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
