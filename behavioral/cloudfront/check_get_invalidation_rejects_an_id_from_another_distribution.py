"""get-invalidation-rejects-an-id-from-another-distribution."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-invalidation-rejects-an-id-from-another-distribution"
GROUP = "invalidation-reference"
SERVICES = ["cloudfront"]

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An invalidation id is scoped to its distribution: read through a sibling it is NoSuchInvalidation,
    with AWS's exact message, even though the id exists and resolves fine through its own distribution.
    """
    cf = ctx.client("cloudfront")
    a = _new_distribution(ctx)["Distribution"]["Id"]
    b = _new_distribution(ctx)["Distribution"]["Id"]
    ia = _invalidate(cf, a, ["/*"], ctx.unique_name("sim2real-inv-"))["Invalidation"]["Id"]
    ib = _invalidate(cf, b, ["/*"], ctx.unique_name("sim2real-inv-"))["Invalidation"]["Id"]

    own = cf.get_invalidation(DistributionId=a, Id=ia)["Invalidation"]["Id"]
    assert own == ia, f"distribution {a} read back {own!r} for its own invalidation {ia!r}"

    code, message = _error(lambda: cf.get_invalidation(DistributionId=b, Id=ia))
    assert (code, message) == ("NoSuchInvalidation", _NO_SUCH_INVALIDATION), (
        f"reading {a}'s invalidation {ia!r} through {b} returned {(code, message)!r}, "
        f"expected ('NoSuchInvalidation', {_NO_SUCH_INVALIDATION!r})"
    )
    code, message = _error(lambda: cf.get_invalidation(DistributionId=a, Id=ib))
    assert (code, message) == ("NoSuchInvalidation", _NO_SUCH_INVALIDATION), (
        f"reading {b}'s invalidation {ib!r} through {a} returned {(code, message)!r}, "
        f"expected ('NoSuchInvalidation', {_NO_SUCH_INVALIDATION!r})"
    )
    listed_b = sorted(i["Id"] for i in _list_invalidations(cf, b))
    assert listed_b == [ib], f"distribution {b} lists {listed_b!r}, expected only its own {ib!r}"


#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: on real AWS is minutes. The teardown polls for that; declaring it here also lifts the suite's
#: per-check and cleanup budgets above the minutes it costs.
_DEPLOYED_DEADLINE_S = 900
#: An invalidation reached Completed in 15-21 s on real AWS (measured twice); the deadline is the
#: tail, not the typical case.
_INVALIDATION_DEADLINE_S = 300

_NO_SUCH_INVALIDATION = "The specified invalidation does not exist."


def _new_distribution(ctx, *, enabled: bool = False, caller_reference: str | None = None) -> dict:
    """Create a distribution in front of a reserved-domain custom origin; register its teardown.

    Disabled by default: an invalidation does not need the distribution to serve, and a disabled
    distribution skips the disable step of the teardown.
    """
    cf = ctx.client("cloudfront")
    ref = caller_reference or ctx.unique_name("sim2real-cf-")
    resp = cf.create_distribution(DistributionConfig=_distribution_config(ref, enabled))
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    cf.tag_resource(
        Resource=resp["Distribution"]["ARN"],
        Tags={"Items": [{"Key": "sim2real:managed", "Value": "true"}]},
    )
    return resp


def _distribution_config(ref: str, enabled: bool) -> dict:
    return {
        "CallerReference": ref,
        "Comment": "sim2real invalidation-reference check",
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
            raise RuntimeError(f"cloudfront distribution {did}: {type(exc).__name__}: {exc}") from exc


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


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS.

    Success is the strongest signal a negative check can get (the target accepted what real AWS
    refuses).
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
