"""invalidation-under-smooth-streaming-behavior-accepted-and-completes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalidation-under-smooth-streaming-behavior-accepted-and-completes"
GROUP = "invalidations"
SERVICES = ["cloudfront"]

#: AWS-managed CachingOptimized cache policy, a public id every account can name.
_MANAGED_POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution deletes only once disabled and deployed; teardown waits up to this long.
_DEPLOY_WAIT_S = 1200

#: An invalidation runs asynchronously; the read polls until it reports Completed.
_COMPLETE_WAIT_S = 600

_STREAM_PATH = "/streams/clip.ism/Manifest"
_PLAIN_PATH = "/files/clip.ism/Manifest"


def _drop_distribution(cf, dist_id: str) -> None:
    """Wait until the disabled distribution has deployed, then delete it."""
    deadline = time.monotonic() + _DEPLOY_WAIT_S
    pause = 2.0
    while True:
        try:
            got = cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if got["Distribution"]["Status"] == "Deployed":
            cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution not deployed within {_DEPLOY_WAIT_S}s")
        # Deployment takes minutes: back off so the wait stays a handful of reads.
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _completed(cf, dist_id: str, inv_id: str) -> dict:
    """Poll GetInvalidation until it reports Completed; return the invalidation."""
    deadline = time.monotonic() + _COMPLETE_WAIT_S
    while True:
        inv = cf.get_invalidation(DistributionId=dist_id, Id=inv_id)["Invalidation"]
        if inv["Status"] == "Completed":
            return inv
        if time.monotonic() > deadline:
            raise AssertionError(f"invalidation not Completed in {_COMPLETE_WAIT_S}s: {inv['Status']!r}")
        time.sleep(2)


def _behavior(pattern: str, smooth: bool) -> dict:
    return {
        "PathPattern": pattern,
        "TargetOriginId": "media",
        "ViewerProtocolPolicy": "redirect-to-https",
        "CachePolicyId": _MANAGED_POLICY,
        "SmoothStreaming": smooth,
    }


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateInvalidation accepts a manifest path served by a Smooth Streaming cache behavior,
    as it does the same file under a plain behavior, and each batch reads back and completes.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/invalidation-specifying-objects.html
    """
    cf = ctx.client("cloudfront")
    ref = ctx.unique_name("sim2real-ss-")
    config = {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "media",
            "DomainName": "media.example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "media",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _MANAGED_POLICY,
        },
        "CacheBehaviors": {"Quantity": 2, "Items": [
            _behavior("/streams/*", True),
            _behavior("/files/*", False),
        ]},
    }
    dist_id = cf.create_distribution(DistributionConfig=config)["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _drop_distribution(cf, dist_id))

    stored = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["CacheBehaviors"]["Items"]
    smooth = {b["PathPattern"]: b["SmoothStreaming"] for b in stored}
    assert smooth == {"/streams/*": True, "/files/*": False}, f"stored behaviors {smooth!r}"

    batches = {}
    for path in (_STREAM_PATH, _PLAIN_PATH):
        made = cf.create_invalidation(DistributionId=dist_id, InvalidationBatch={
            "Paths": {"Quantity": 1, "Items": [path]},
            "CallerReference": ctx.unique_name("sim2real-inv-"),
        })["Invalidation"]
        batches[path] = made["Id"]
    assert batches[_STREAM_PATH] != batches[_PLAIN_PATH], "two batches share one id"

    for path, inv_id in batches.items():
        inv = _completed(cf, dist_id, inv_id)
        items = inv["InvalidationBatch"]["Paths"]["Items"]
        assert items == [path], f"invalidation {path!r} reads back paths {items!r}"

    listed = set()
    for page in cf.get_paginator("list_invalidations").paginate(DistributionId=dist_id):
        listed.update(item["Id"] for item in page["InvalidationList"].get("Items", []))
    assert set(batches.values()) <= listed, (
        f"ListInvalidations lacks {sorted(set(batches.values()) - listed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
