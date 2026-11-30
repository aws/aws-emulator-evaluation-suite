"""distribution-id-resolves-from-its-domain-name-across-pages."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-id-resolves-from-its-domain-name-across-pages"
GROUP = "distribution-lookup"
SERVICES = ["cloudfront"]

@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Given only a domain name, paginated ListDistributions (MaxItems=1) resolves the right one of
    two distributions, and the invalidation created on that id lands only on that distribution."""
    cf = ctx.client("cloudfront")
    a = _new_distribution(ctx)["Distribution"]
    b = _new_distribution(ctx)["Distribution"]
    assert a["DomainName"] != b["DomainName"], f"two distributions share domain {a['DomainName']!r}"

    by_domain: dict[str, list[str]] = {}
    marker, pages = None, 0
    while True:
        kw = {"MaxItems": "1"}
        if marker:
            kw["Marker"] = marker
        page = cf.list_distributions(**kw)["DistributionList"]
        pages += 1
        for item in page.get("Items") or []:
            by_domain.setdefault(item["DomainName"], []).append(item["Id"])
        if not page.get("IsTruncated"):
            break
        marker = page["NextMarker"]
        assert pages < 500, f"ListDistributions did not terminate after {pages} pages"

    assert pages >= 2, f"MaxItems=1 over at least two distributions returned {pages} page(s)"
    for d in (a, b):
        hits = by_domain.get(d["DomainName"], [])
        assert hits == [d["Id"]], (
            f"domain {d['DomainName']!r} resolves to {hits!r} across the listing, expected [{d['Id']!r}]"
        )

    target = by_domain[b["DomainName"]][0]
    got = cf.get_distribution(Id=target)["Distribution"]["DomainName"]
    assert got == b["DomainName"], f"GetDistribution({target}) reports domain {got!r}"
    inv = _invalidate(cf, target, ["/*"], ctx.unique_name("sim2real-inv-"))["Invalidation"]
    assert [i["Id"] for i in _list_invalidations(cf, target)] == [inv["Id"]], (
        f"the resolved distribution {target} does not list the invalidation {inv['Id']!r}"
    )
    assert _list_invalidations(cf, a["Id"]) == [], "the OTHER distribution received the invalidation"


#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: on real AWS takes minutes.
_DEPLOYED_DEADLINE_S = 900
#: An invalidation typically completes in 15-21 s; the deadline covers the tail.
_INVALIDATION_DEADLINE_S = 300


def _new_distribution(ctx, *, enabled: bool = False, caller_reference: str | None = None) -> dict:
    """Create a distribution in front of a reserved-domain custom origin; register its teardown.

    Disabled by default: an invalidation does not need it to serve, and teardown skips the disable.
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


def _list_invalidations(cf, did: str) -> list[dict]:
    """Every invalidation summary on the distribution, following NextMarker."""
    out: list[dict] = []
    marker = None
    while True:
        kw = {"DistributionId": did}
        if marker:
            kw["Marker"] = marker
        page = cf.list_invalidations(**kw)["InvalidationList"]
        out.extend(page.get("Items") or [])
        if not page.get("IsTruncated"):
            return out
        marker = page["NextMarker"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
