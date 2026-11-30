"""delete-distribution-rejected-for-a-stale-etag-while-otherwise-deletable."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-distribution-rejected-for-a-stale-etag-while-otherwise-deletable"
GROUP = "distribution-teardown"
SERVICES = ["cloudfront"]

#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution reaches Deployed in minutes, not seconds; the two waits below cost most of this.
_DEPLOYED_DEADLINE_S = 900

_PRECONDITION_FAILED = (
    "The request failed because it didn't meet the preconditions in one or more request-header fields."
)
_NO_SUCH_DISTRIBUTION = "The specified distribution does not exist."


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteDistribution rejects a stale If-Match with PreconditionFailed even once the
    distribution is disabled and Deployed, and it survives unchanged; the identical delete with
    the current ETag then succeeds and the id stops resolving.
    """
    cf = ctx.client("cloudfront")
    did = _new_distribution(ctx, comment="sim2real-v1")["Distribution"]["Id"]

    etag_v1 = _wait_deployed(cf, did)
    cfg = cf.get_distribution_config(Id=did)["DistributionConfig"]
    cfg["Comment"] = "sim2real-v2"
    cf.update_distribution(Id=did, DistributionConfig=cfg, IfMatch=etag_v1)
    etag_v2 = _wait_deployed(cf, did)
    # etag_v1 is now stale: it names a config this distribution already moved past.

    code, message, status = _error(lambda: cf.delete_distribution(Id=did, IfMatch=etag_v1))
    assert code == "PreconditionFailed", (
        f"deleting the disabled, Deployed distribution {did} with a stale ETag returned {code!r}, "
        f"expected PreconditionFailed"
    )
    assert message == _PRECONDITION_FAILED, f"unexpected PreconditionFailed message: {message!r}"
    assert status == 412, f"expected HTTP 412 for PreconditionFailed, got {status!r}"

    still = cf.get_distribution(Id=did)["Distribution"]
    assert still["DistributionConfig"]["Comment"] == "sim2real-v2", (
        f"the rejected stale-etag delete must not mutate {did}, got Comment="
        f"{still['DistributionConfig']['Comment']!r}"
    )

    cf.delete_distribution(Id=did, IfMatch=etag_v2)
    code2, message2, _status2 = _error(lambda: cf.get_distribution(Id=did))
    assert code2 == "NoSuchDistribution", f"the deleted distribution {did} still reads ({code2!r})"
    assert message2 == _NO_SUCH_DISTRIBUTION, f"unexpected NoSuchDistribution message: {message2!r}"


# ===== plumbing =====


def _new_distribution(ctx, *, comment: str) -> dict:
    """Create a disabled distribution in front of a reserved-domain custom origin; register its
    teardown. Disabled from the start: this check's claim is about the ETag precondition on
    delete, not about the Enabled gate, so there is no disable step to race against.
    """
    cf = ctx.client("cloudfront")
    ref = ctx.unique_name("sim2real-cf-")
    resp = cf.create_distribution(DistributionConfig=_distribution_config(ref, comment))
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    return resp


def _distribution_config(ref: str, comment: str) -> dict:
    return {
        "CallerReference": ref,
        "Comment": comment,
        "Enabled": False,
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


def _poll_until(probe, predicate, *, timeout_s=60, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        assert time.monotonic() < deadline, (
            f"timed out waiting for {description} after {timeout_s}s (last: {last!r})"
        )
        time.sleep(interval_s)


def _wait_deployed(cf, did: str, *, interval_s=15) -> str:
    """Poll GetDistribution to Status == 'Deployed'; return the ETag read at that moment."""
    holder: dict = {}

    def probe():
        got = cf.get_distribution(Id=did)
        holder["etag"] = got["ETag"]
        return got["Distribution"]["Status"]

    _poll_until(
        probe,
        lambda status: status == "Deployed",
        timeout_s=_DEPLOYED_DEADLINE_S,
        interval_s=interval_s,
        description=f"{did} to reach Deployed",
    )
    return holder["etag"]


def _delete_distribution(ctx, did: str) -> None:
    """Disable (if needed), wait for Deployed, delete. A failed delete raises; it never leaks
    silently, since nothing downstream reads a printed line.
    """
    cf = ctx.client("cloudfront")
    try:
        got = cf.get_distribution(Id=did)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    cfg_body = got["Distribution"]["DistributionConfig"]
    if cfg_body["Enabled"]:
        cfg = cf.get_distribution_config(Id=did)
        body = cfg["DistributionConfig"]
        body["Enabled"] = False
        cf.update_distribution(Id=did, DistributionConfig=body, IfMatch=cfg["ETag"])
    etag = _wait_deployed(cf, did)
    try:
        cf.delete_distribution(Id=did, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise


def _error(fn) -> tuple[str, str | None, int | None]:
    """The (code, message, HTTP status) fn() raises; raises itself when the call SUCCEEDS.

    Success is the strongest signal a negative check can get (the target accepted what real AWS
    refuses), so it must not be reduced to a falsy code that reads like a naming difference.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"the call succeeded, returning {result!r}; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
