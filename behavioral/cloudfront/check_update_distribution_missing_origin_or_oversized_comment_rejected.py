"""update-distribution-missing-origin-or-oversized-comment-rejected."""
from __future__ import annotations

import copy
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-distribution-missing-origin-or-oversized-comment-rejected"
GROUP = "distribution-config"
SERVICES = ["cloudfront"]

#: AWS's managed CachingOptimized cache policy id (reference data every account can use).
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: The longest wait any step takes (a distribution reaching Deployed); a ceiling to fail at,
#: never a latency claim.
_DEPLOYED_DEADLINE_S = 1800

_NO_SUCH_ORIGIN = (
    "NoSuchOrigin",
    "One or more of your cache behavior target origins or origin groups do not exist.",
)
_COMMENT_TOO_BIG = ("InvalidArgument", "The parameter Comment is too big.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDistribution refuses a DefaultCacheBehavior or ordered CacheBehaviors item whose
    TargetOriginId names no origin (NoSuchOrigin) and a 129-character Comment (InvalidArgument);
    each refusal leaves GetDistributionConfig unchanged, and a 128-character Comment is accepted.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateDistribution.html
    """
    cf = ctx.client("cloudfront")

    marker = ctx.unique_name("sim2real-behav-cfud-")
    created = cf.create_distribution(DistributionConfig=_initial_config(ctx, marker))
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist_id))

    _wait_deployed(cf, dist_id)
    original = cf.get_distribution_config(Id=dist_id)
    original_cfg, original_etag = original["DistributionConfig"], original["ETag"]
    assert original_cfg["DefaultCacheBehavior"]["TargetOriginId"] == "primary-origin", (
        f"expected the default cache behavior to target primary-origin, got "
        f"{original_cfg['DefaultCacheBehavior']['TargetOriginId']!r}"
    )
    assert original_cfg["CacheBehaviors"]["Items"][0]["TargetOriginId"] == "primary-origin", (
        f"expected the ordered cache behavior to target primary-origin, got "
        f"{original_cfg['CacheBehaviors']['Items'][0]['TargetOriginId']!r}"
    )

    # 1. A DefaultCacheBehavior naming no origin is refused with NoSuchOrigin.
    bad_default = copy.deepcopy(original_cfg)
    bad_default["DefaultCacheBehavior"]["TargetOriginId"] = "does-not-exist"
    status = _expect_error(
        lambda: cf.update_distribution(Id=dist_id, IfMatch=original_etag, DistributionConfig=bad_default),
        *_NO_SUCH_ORIGIN,
    )
    assert status == 404, f"expected HTTP 404 for NoSuchOrigin, got {status!r}"
    _assert_unchanged(cf, dist_id, original_cfg, original_etag)

    # 2. An ordered CacheBehaviors item naming no origin is refused the same way.
    bad_ordered = copy.deepcopy(original_cfg)
    bad_ordered["CacheBehaviors"]["Items"][0]["TargetOriginId"] = "does-not-exist"
    status = _expect_error(
        lambda: cf.update_distribution(Id=dist_id, IfMatch=original_etag, DistributionConfig=bad_ordered),
        *_NO_SUCH_ORIGIN,
    )
    assert status == 404, f"expected HTTP 404 for NoSuchOrigin, got {status!r}"
    _assert_unchanged(cf, dist_id, original_cfg, original_etag)

    # 3. A 129-character Comment is refused as too big.
    comment_129 = (marker + "q" * 200)[:129]
    assert len(comment_129) == 129, len(comment_129)
    bad_comment = copy.deepcopy(original_cfg)
    bad_comment["Comment"] = comment_129
    status = _expect_error(
        lambda: cf.update_distribution(Id=dist_id, IfMatch=original_etag, DistributionConfig=bad_comment),
        *_COMMENT_TOO_BIG,
    )
    assert status == 400, f"expected HTTP 400 for InvalidArgument, got {status!r}"
    _assert_unchanged(cf, dist_id, original_cfg, original_etag)

    # POSITIVE CONTROL: the same shape with a 128-character Comment is accepted.
    comment_128 = comment_129[:128]
    assert len(comment_128) == 128, len(comment_128)
    good_comment = copy.deepcopy(original_cfg)
    good_comment["Comment"] = comment_128
    updated = cf.update_distribution(Id=dist_id, IfMatch=original_etag, DistributionConfig=good_comment)
    assert updated["ETag"] != original_etag, "an accepted UpdateDistribution must advance the ETag"
    _wait_deployed(cf, dist_id)

    final = cf.get_distribution_config(Id=dist_id)
    assert final["DistributionConfig"]["Comment"] == comment_128, (
        f"expected the accepted Comment to read back {comment_128!r}, got "
        f"{final['DistributionConfig']['Comment']!r}"
    )
    assert final["ETag"] == updated["ETag"], (
        f"GetDistributionConfig reports ETag {final['ETag']!r}, UpdateDistribution returned "
        f"{updated['ETag']!r}"
    )


# ===== helpers =====


def _initial_config(ctx, marker: str) -> dict:
    """A valid DistributionConfig with one origin, named by both cache behaviors."""
    domain = f"{ctx.unique_name('sim2real-behav-cfud-origin-')}.example.com"
    origin_id = "primary-origin"
    return {
        "CallerReference": marker,
        "Comment": marker,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": origin_id,
            "DomainName": domain,
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": origin_id,
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_OPTIMIZED,
        },
        "CacheBehaviors": {"Quantity": 1, "Items": [{
            "PathPattern": "/api/*",
            "TargetOriginId": origin_id,
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_OPTIMIZED,
        }]},
    }


def _assert_unchanged(cf, dist_id: str, original_cfg: dict, original_etag: str) -> None:
    """A refused UpdateDistribution must leave the stored config and ETag exactly as they were."""
    after = cf.get_distribution_config(Id=dist_id)
    assert after["ETag"] == original_etag, (
        f"a refused UpdateDistribution rotated the ETag {original_etag!r} -> {after['ETag']!r}"
    )
    assert after["DistributionConfig"] == original_cfg, (
        f"a refused UpdateDistribution changed the stored config to {after['DistributionConfig']!r}"
    )


def _expect_error(fn, code: str, message: str) -> int:
    """Call fn(), which AWS must refuse with (code, message); return the HTTP status.

    An unexpected success raises, so a target that accepts what AWS refuses fails as an
    accepted call, never as a code mismatch.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        assert (err.get("Code"), err.get("Message")) == (code, message), (
            f"expected ({code!r}, {message!r}), got ({err.get('Code')!r}, {err.get('Message')!r})"
        )
        return status
    raise AssertionError(f"expected ({code!r}, {message!r}), but the call succeeded: {result!r}")


def _poll_until(probe, predicate, *, timeout_s, interval_s=10.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {description} after {timeout_s}s (last: {last!r})")


def _wait_deployed(cf, dist_id: str) -> None:
    """Poll GetDistribution until Status == 'Deployed'."""
    _poll_until(
        lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
        lambda status: status == "Deployed",
        timeout_s=_DEPLOYED_DEADLINE_S,
        description=f"distribution {dist_id} reaching Deployed",
    )


def _retire_distribution(cf, dist_id: str) -> None:
    """Disable if enabled, wait for Deployed, delete. A failure other than not-found raises."""
    try:
        resp = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    cfg, etag = resp["DistributionConfig"], resp["ETag"]
    if cfg.get("Enabled"):
        cfg["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)
    _wait_deployed(cf, dist_id)
    etag = cf.get_distribution_config(Id=dist_id)["ETag"]
    try:
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
