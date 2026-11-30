"""delete-distribution-stale-etag-rejected-while-update-is-still-deploying."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-distribution-stale-etag-rejected-while-update-is-still-deploying"
GROUP = "distribution-errors"
SERVICES = ["cloudfront"]

_PRECONDITION_FAILED = (
    "The request failed because it didn't meet the preconditions in one or more request-header fields."
)
_NO_SUCH_DISTRIBUTION = "The specified distribution does not exist."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteDistribution checks If-Match before checking whether deployment has finished: a stale
    ETag superseded by an update still in progress is PreconditionFailed, and the refused delete
    leaves the distribution unchanged. Once deployment finishes the identical delete succeeds.
    """
    cf = ctx.client("cloudfront")
    did = _new_distribution(ctx)["Distribution"]["Id"]

    cfg = cf.get_distribution_config(Id=did)
    stale = cfg["ETag"]
    body = cfg["DistributionConfig"]
    body["Comment"] = "sim2real cloudfront first update"
    updated = cf.update_distribution(Id=did, DistributionConfig=body, IfMatch=stale)
    fresh = updated["ETag"]
    assert fresh != stale, f"a successful update left the ETag at {stale!r}"
    assert updated["Distribution"]["Status"] != "Deployed", (
        f"distribution {did} already reports Deployed right after the update; the still-deploying "
        f"window this check relies on did not hold (status {updated['Distribution']['Status']!r})"
    )

    code, message = _error(lambda: cf.delete_distribution(Id=did, IfMatch=stale))
    assert code == "PreconditionFailed", f"a delete with superseded ETag {stale!r} returned {code!r}"
    assert message == _PRECONDITION_FAILED, f"expected message {_PRECONDITION_FAILED!r}, got {message!r}"

    now = cf.get_distribution(Id=did)
    assert now["Distribution"]["Id"] == did, "a refused delete must leave the distribution in place"
    assert now["Distribution"]["DistributionConfig"]["Comment"] == "sim2real cloudfront first update", (
        "a refused delete must not change the stored config; comment is now "
        f"{now['Distribution']['DistributionConfig']['Comment']!r}"
    )
    assert now["ETag"] == fresh, f"a refused delete moved the ETag to {now['ETag']!r}"

    _wait_deployed(cf, did)
    cf.delete_distribution(Id=did, IfMatch=fresh)
    code2, message2 = _error(lambda: cf.get_distribution(Id=did))
    assert code2 == "NoSuchDistribution", f"the deleted distribution {did} still reads ({code2!r})"
    assert message2 == _NO_SUCH_DISTRIBUTION, (
        f"expected message {_NO_SUCH_DISTRIBUTION!r}, got {message2!r}"
    )


# ===== helpers =====
#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: on real AWS is minutes. The teardown polls for that; declaring it here also lifts the suite's
#: per-check and cleanup budgets above the minutes it costs.
_DEPLOYED_DEADLINE_S = 900


def _new_distribution(ctx, *, enabled: bool = False, caller_reference: str | None = None) -> dict:
    """Create a tagged distribution in front of a reserved-domain custom origin; register its teardown.

    Disabled by default: an invalidation does not need the distribution to serve, and a disabled
    distribution skips the disable step of the teardown.
    """
    cf = ctx.client("cloudfront")
    ref = caller_reference or ctx.unique_name("sim2real-cf-")
    resp = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": _distribution_config(ref, enabled),
        "Tags": {"Items": [{"Key": "sim2real-behav", "Value": "update-distribution-rejects-a-stale-etag"}]},
    })
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    return resp


def _distribution_config(ref: str, enabled: bool) -> dict:
    return {
        "CallerReference": ref,
        "Comment": "sim2real cloudfront distribution-concurrency",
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


def _wait_deployed(cf, did: str, *, timeout_s: int = _DEPLOYED_DEADLINE_S, interval_s: float = 15) -> None:
    """Poll GetDistribution until Status == 'Deployed'; raises on timeout rather than giving up silently."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.get_distribution(Id=did)["Distribution"]["Status"]
        if status == "Deployed":
            return
        assert time.monotonic() < deadline, (
            f"{did} did not reach Deployed within {timeout_s}s (last status {status!r})"
        )
        time.sleep(interval_s)


def _delete_distribution(ctx, did: str) -> None:
    """Disable (if needed), wait for the change to deploy, delete. Raises on anything but NoSuchDistribution."""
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
            raise TimeoutError(
                f"cloudfront distribution {did} not deletable within {_DEPLOYED_DEADLINE_S}s "
                f"(status {dist['Status']!r})"
            )
        time.sleep(10)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS.

    Success is the strongest signal a negative check can get (the target accepted what real AWS
    refuses), so it must not collapse into a falsy code that reads like a naming difference.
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
