"""cache-tag-invalidation-completes-on-a-distribution-without-cache-tag-config."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-tag-invalidation-completes-on-a-distribution-without-cache-tag-config"
GROUP = "invalidation"
SERVICES = ["cloudfront"]

_MANAGED_POLICY_ID = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: An invalidation runs across the edge fleet; a disabled distribution deletes once Deployed.
_COMPLETION_WAIT_S = 900
_DELETE_WAIT_S = 1200


def _retire(cf, dist: str) -> None:
    """Delete the distribution once its status is Deployed; NoSuchDistribution means done."""
    deadline = time.monotonic() + _DELETE_WAIT_S
    pause = 2.0  # back off: a ready target answers at once, a deploy takes minutes
    while True:
        try:
            now = cf.get_distribution(Id=dist)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if now["Distribution"]["Status"] == "Deployed":
            cf.delete_distribution(Id=dist, IfMatch=now["ETag"])
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"distribution remained {now['Distribution']['Status']!r} past the delete deadline"
            )
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _summary(cf, dist: str, inv_id: str) -> dict | None:
    for page in cf.get_paginator("list_invalidations").paginate(DistributionId=dist):
        for item in page["InvalidationList"].get("Items", []):
            if item["Id"] == inv_id:
                return item
    return None


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A '#' cache-tag item is accepted beside a path on a distribution with no CacheTagConfig:
    the batch reads back unchanged and runs to Completed, with no tag header named anywhere.
    """
    cf = ctx.client("cloudfront")
    created = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-notagcfg-"),
        "Comment": "sim2real no cache tag configuration",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "upstream",
            "DomainName": "example.net",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "upstream",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _MANAGED_POLICY_ID,
        },
    })
    dist = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist: _retire(cf, d))

    cfg = cf.get_distribution_config(Id=dist)["DistributionConfig"]
    assert "CacheTagConfig" not in cfg, (
        f"a distribution created without CacheTagConfig reads one back: {cfg['CacheTagConfig']!r}"
    )

    items = ["#catalog:spring", "/catalog/index.html"]
    inv = cf.create_invalidation(DistributionId=dist, InvalidationBatch={
        "Paths": {"Quantity": len(items), "Items": items},
        "CallerReference": ctx.unique_name("sim2real-inv-"),
    })["Invalidation"]
    stored = inv["InvalidationBatch"]["Paths"]
    assert stored["Quantity"] == 2 and sorted(stored["Items"]) == sorted(items), (
        f"CreateInvalidation stored {stored!r}, expected {sorted(items)!r}"
    )

    deadline = time.monotonic() + _COMPLETION_WAIT_S
    pause = 2.0  # back off: a ready target answers at once, a deploy takes minutes
    while True:
        got = cf.get_invalidation(DistributionId=dist, Id=inv["Id"])["Invalidation"]
        if got["Status"] == "Completed" or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert got["Status"] == "Completed", f"the invalidation ended the wait as {got['Status']!r}"
    read = got["InvalidationBatch"]["Paths"]
    assert read["Quantity"] == 2 and sorted(read["Items"]) == sorted(items), (
        f"GetInvalidation reports {read!r}, expected {sorted(items)!r}"
    )

    summary = _summary(cf, dist, inv["Id"])
    assert summary is not None and summary["Status"] == "Completed", (
        f"ListInvalidations summary for the batch is {summary!r}, expected status Completed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
