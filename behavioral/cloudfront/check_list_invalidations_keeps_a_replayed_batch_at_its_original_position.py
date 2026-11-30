"""list-invalidations-keeps-a-replayed-batch-at-its-original-position."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-invalidations-keeps-a-replayed-batch-at-its-original-position"
GROUP = "invalidation-pagination"
SERVICES = ["cloudfront"]

@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A replayed batch keeps its original CreateTime and its place in ListInvalidations, behind the
    newer batches, so a retry never makes an old invalidation read as the latest one."""
    cf = ctx.client("cloudfront")
    did = _new_distribution(ctx)["Distribution"]["Id"]
    refs = [ctx.unique_name(f"sim2real-inv-{n}-") for n in range(3)]

    # fixed-wait: each pause keeps CreateTime values distinct, so no order is decided by a tie
    made = [_invalidate(cf, did, ["/p0.html"], refs[0])["Invalidation"]]
    time.sleep(1.5)  # fixed-wait: distinct CreateTime values
    made.append(_invalidate(cf, did, ["/p1.html"], refs[1])["Invalidation"])
    time.sleep(1.5)  # fixed-wait: distinct CreateTime values
    made.append(_invalidate(cf, did, ["/p2.html"], refs[2])["Invalidation"])
    time.sleep(1.5)  # fixed-wait: a re-stamped replay would read newer than the last batch

    replay = _invalidate(cf, did, ["/p0.html"], refs[0])["Invalidation"]
    assert replay["Id"] == made[0]["Id"], "replaying the oldest batch minted a new invalidation"
    assert replay["CreateTime"] == made[0]["CreateTime"], (
        f"the replay reports CreateTime {replay['CreateTime']!r}, the original {made[0]['CreateTime']!r}"
    )

    listed = _list_invalidations(cf, did)
    order = [i["Id"] for i in listed]
    want = [m["Id"] for m in reversed(made)]
    assert order == want, (
        f"ListInvalidations order is {[want.index(i) if i in want else i for i in order]!r} "
        f"(0 = newest); a replay must not move the oldest batch forward"
    )
    oldest = listed[-1]
    assert oldest["CreateTime"] == made[0]["CreateTime"], (
        f"the listing re-stamped the replayed batch: {oldest['CreateTime']!r} vs {made[0]['CreateTime']!r}"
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
    resp = cf.create_distribution(DistributionConfig=_distribution_config(ref, enabled))
    did = resp["Distribution"]["Id"]
    cf.tag_resource(Resource=resp["Distribution"]["ARN"], Tags={"Items": [{"Key": "sim2real", "Value": "true"}]})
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
