"""create-invalidation-rejects-an-unknown-distribution."""

from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-invalidation-rejects-an-unknown-distribution"
GROUP = "invalidation-reference"
SERVICES = ["cloudfront"]

#: The message CloudFront returns for NoSuchDistribution, across every operation that takes a
#: distribution id.
_NO_SUCH_DISTRIBUTION = "The specified distribution does not exist."

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Creating or reading an invalidation on a distribution id that does not exist is NoSuchDistribution.

    A target keying invalidations by whatever id it is given would wrongly accept a derived,
    nonexistent one; the live distribution beside it is the positive control.
    """
    cf = ctx.client("cloudfront")
    did = _new_distribution(ctx)["Distribution"]["Id"]
    good = _invalidate(cf, did, ["/*"], ctx.unique_name("sim2real-inv-"))["Invalidation"]["Id"]

    ghost = "E" + uuid.uuid4().hex[:13].upper()
    assert ghost != did, f"minted ghost id {ghost!r} collides with the live distribution"

    code, message = _error(lambda: _invalidate(cf, ghost, ["/*"], ctx.unique_name("sim2real-inv-")))
    assert code == "NoSuchDistribution", (
        f"CreateInvalidation on unknown distribution {ghost!r} returned {code!r}"
    )
    assert message == _NO_SUCH_DISTRIBUTION, (
        f"CreateInvalidation on unknown distribution {ghost!r} returned message {message!r}, "
        f"expected {_NO_SUCH_DISTRIBUTION!r}"
    )

    code, message = _error(lambda: cf.get_invalidation(DistributionId=ghost, Id=good))
    assert code == "NoSuchDistribution", (
        f"GetInvalidation of a real invalidation id through unknown distribution {ghost!r} "
        f"returned {code!r}, expected NoSuchDistribution"
    )
    assert message == _NO_SUCH_DISTRIBUTION, (
        f"GetInvalidation through unknown distribution {ghost!r} returned message {message!r}, "
        f"expected {_NO_SUCH_DISTRIBUTION!r}"
    )

    code, message = _error(lambda: cf.list_invalidations(DistributionId=ghost))
    assert code == "NoSuchDistribution", f"ListInvalidations on {ghost!r} returned {code!r}"
    assert message == _NO_SUCH_DISTRIBUTION, (
        f"ListInvalidations on unknown distribution {ghost!r} returned message {message!r}, "
        f"expected {_NO_SUCH_DISTRIBUTION!r}"
    )

    ids = [i["Id"] for i in _list_invalidations(cf, did)]
    assert ids == [good], f"the live control distribution lists {ids!r}, expected [{good!r}]"


#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: on real AWS is minutes. The teardown polls for that; declaring it here also lifts the suite's
#: per-check and cleanup budgets above the minutes it costs.
_DEPLOYED_DEADLINE_S = 900
#: An invalidation reached Completed in 15-21 s on real AWS (measured twice); the deadline is the
#: tail, not the typical case.
_INVALIDATION_DEADLINE_S = 300


def _new_distribution(ctx, *, enabled: bool = False, caller_reference: str | None = None) -> dict:
    """Create a tagged distribution in front of a reserved-domain custom origin; register its teardown.

    Disabled by default: an invalidation does not need the distribution to serve, and a disabled
    distribution skips the disable step of the teardown.
    """
    cf = ctx.client("cloudfront")
    ref = caller_reference or ctx.unique_name("sim2real-cf-")
    resp = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": _distribution_config(ref, enabled),
        "Tags": {"Items": [{"Key": "sim2real", "Value": ref}]},
    })
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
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
    """Disable (if needed), wait for the change to deploy, delete."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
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
            raise AssertionError(
                f"cloudfront distribution {did} not deletable within "
                f"{_DEPLOYED_DEADLINE_S}s (status {dist['Status']!r})"
            )
        time.sleep(10)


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
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS.

    Success is the strongest signal a negative check can get (the target accepted what real AWS
    refuses).
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
