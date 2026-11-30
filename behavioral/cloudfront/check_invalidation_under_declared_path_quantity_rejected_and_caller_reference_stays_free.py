"""invalidation-under-declared-path-quantity-rejected-and-caller-reference-stays-free."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalidation-under-declared-path-quantity-rejected-and-caller-reference-stays-free"
GROUP = "invalidation-validation"
SERVICES = ["cloudfront"]

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Paths.Quantity BELOW its Items count is InconsistentQuantities, never a truncated batch, and
    the refusal leaves its CallerReference unclaimed: the corrected batch under it creates the
    invalidation, so a client that fixes the count and retries is not told the reference is taken."""
    cf = ctx.client("cloudfront")
    did = _new_distribution(ctx)["Distribution"]["Id"]
    ref = ctx.unique_name("sim2real-inv-")
    paths = ["/page1.html", "/page2.html"]

    control = _invalidate(cf, did, ["/control.html"], ctx.unique_name("sim2real-inv-"))["Invalidation"]

    code, message = _error(lambda: _invalidate(cf, did, paths, ref, quantity=1))
    assert (code, message) == (
        "InconsistentQuantities",
        "The specified quantity of Paths (1) does not match the actual quantity supplied (2).",
    ), f"Quantity=1 over two paths returned {code!r}: {message!r}"
    ids = sorted(i["Id"] for i in _list_invalidations(cf, did))
    assert ids == [control["Id"]], (
        f"after the refused batch the distribution lists {len(ids)} invalidations, expected only the control"
    )

    fixed = _invalidate(cf, did, paths, ref)["Invalidation"]
    assert fixed["Id"] != control["Id"], "the corrected batch was answered with the control's invalidation"
    batch = cf.get_invalidation(DistributionId=did, Id=fixed["Id"])["Invalidation"]["InvalidationBatch"]
    assert batch["CallerReference"] == ref, (
        f"the corrected invalidation carries CallerReference {batch['CallerReference']!r}, sent {ref!r}"
    )
    assert batch["Paths"]["Quantity"] == 2 and sorted(batch["Paths"]["Items"]) == sorted(paths), (
        f"the corrected invalidation covers {batch['Paths']!r}, sent {paths!r}"
    )
    after = sorted(i["Id"] for i in _list_invalidations(cf, did))
    assert after == sorted([control["Id"], fixed["Id"]]), (
        f"the distribution lists {len(after)} invalidations, expected the control and the corrected batch"
    )


#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: takes minutes. The teardown polls for that.
_DEPLOYED_DEADLINE_S = 900
#: An invalidation typically reaches Completed in 15-21 s; the deadline covers the tail.
_INVALIDATION_DEADLINE_S = 300


def _new_distribution(ctx, *, enabled: bool = False, caller_reference: str | None = None) -> dict:
    """Create a distribution in front of a reserved-domain custom origin; register its teardown.

    Disabled by default: an invalidation does not need it to serve, and teardown skips the disable.
    """
    cf = ctx.client("cloudfront")
    ref = caller_reference or ctx.unique_name("sim2real-cf-")
    resp = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": _distribution_config(ref, enabled),
        "Tags": {"Items": [{"Key": "sim2real-check", "Value": CHECK}]},
    })
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    return resp


def _distribution_config(ref: str, enabled: bool) -> dict:
    return {
        "CallerReference": ref,
        "Comment": "sim2real invalidation check",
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
