"""create-invalidation-via-cli-lands-the-same-record-as-the-sdk."""

from __future__ import annotations

import sys
import time
import subprocess

from fidelity_tests_runner import require_tools

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-invalidation-via-cli-lands-the-same-record-as-the-sdk"
GROUP = "invalidation-cli"
SERVICES = ["cloudfront"]

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`aws cloudfront create-invalidation --paths "/*"` prints an id that resolves through the SDK
    to the only invalidation on the distribution: completed, exactly /*, with a CallerReference."""
    require_tools("aws")
    cf = ctx.client("cloudfront")
    did = _new_distribution(ctx)["Distribution"]["Id"]

    # The CLI mints the CallerReference and wraps --paths itself, unlike any SDK request.
    proc = subprocess.run(
        ["aws", "cloudfront", "create-invalidation", "--distribution-id", did, "--paths", "/*",
         "--query", "Invalidation.Id", "--output", "text"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, f"aws cloudfront create-invalidation failed: {proc.stderr[-600:]!r}"
    iid = proc.stdout.strip()
    assert iid and " " not in iid, f"the CLI printed {proc.stdout!r}, expected one invalidation id"

    done = _wait_completed(cf, did, iid)
    batch = done["InvalidationBatch"]
    assert batch["Paths"] == {"Quantity": 1, "Items": ["/*"]}, (
        f"the CLI's invalidation covers {batch['Paths']!r}, expected exactly /*"
    )
    assert batch.get("CallerReference"), f"the CLI-built batch stored no CallerReference: {batch!r}"
    ids = [i["Id"] for i in _list_invalidations(cf, did)]
    assert ids == [iid], f"the distribution lists {ids!r}, expected only the CLI's {iid!r}"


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


def _wait_completed(cf, did: str, iid: str) -> dict:
    """Poll one invalidation to its terminal state and return it."""
    deadline = time.monotonic() + _INVALIDATION_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = cf.get_invalidation(DistributionId=did, Id=iid)["Invalidation"]
        if last["Status"] == "Completed":
            return last
        time.sleep(5)
    raise AssertionError(
        f"invalidation {iid} on {did} did not reach Completed within "
        f"{_INVALIDATION_DEADLINE_S}s; last read {last!r}"
    )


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
