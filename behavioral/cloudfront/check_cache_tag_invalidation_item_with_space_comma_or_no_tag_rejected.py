"""cache-tag-invalidation-item-with-space-comma-or-no-tag-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-tag-invalidation-item-with-space-comma-or-no-tag-rejected"
GROUP = "invalidation"
SERVICES = ["cloudfront"]

_CACHING_OPTIMIZED_ID = "658327ea-f89d-4fab-a63d-7e88639e58f6"
_HEADER = "x-sim2real-tags"
_INVALID_PATHS_MSG = "Your request contains one or more invalid invalidation paths."
#: Deleting a distribution waits for its last change to deploy.
_TEARDOWN_DEADLINE_S = 1200
_LISTING_DEADLINE_S = 120


def _refused(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; raises if it is accepted."""
    try:
        resp = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {resp!r}")


def _remove_distribution(cf, ident: str) -> None:
    """Poll until the distribution is Deployed, then delete it; not-found means already gone."""
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    pause = 2.0  # back off: a ready target answers at once, a deploy takes minutes
    while True:
        try:
            cur = cf.get_distribution(Id=ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        status = cur["Distribution"]["Status"]
        if status == "Deployed":
            cf.delete_distribution(Id=ident, IfMatch=cur["ETag"])
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution not deletable before deadline (status {status!r})")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _batch(item: str, ref: str) -> dict:
    return {"Paths": {"Quantity": 1, "Items": [item]}, "CallerReference": ref}


def _listed(cf, ident: str) -> set[str]:
    found: set[str] = set()
    for page in cf.get_paginator("list_invalidations").paginate(DistributionId=ident):
        found.update(i["Id"] for i in page["InvalidationList"].get("Items", []))
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cache-tag item must name a tag of visible ASCII: a space, a comma or no tag after '#'
    is refused with InvalidArgument and records nothing, while '#brand:acme-01' is accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/invalidation-by-tags.html
    """
    cf = ctx.client("cloudfront")
    dist_cfg = {
        "CallerReference": ctx.unique_name("sim2real-tagchars-"),
        "Comment": "sim2real cache tag grammar",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "primary",
            "DomainName": "example.org",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "primary",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": _CACHING_OPTIMIZED_ID,
        },
        "CacheTagConfig": {"HeaderName": _HEADER},
    }
    ident = cf.create_distribution(DistributionConfig=dist_cfg)["Distribution"]["Id"]
    ctx.on_cleanup(lambda i=ident: _remove_distribution(cf, i))

    legal = "#brand:acme-01"
    good = cf.create_invalidation(
        DistributionId=ident, InvalidationBatch=_batch(legal, ctx.unique_name("sim2real-ok-"))
    )["Invalidation"]
    assert good["InvalidationBatch"]["Paths"]["Items"] == [legal], (
        f"the legal tag item was stored as {good['InvalidationBatch']['Paths']!r}"
    )

    for bad in ("#brand acme", "#brand,acme", "#"):
        code, msg = _refused(lambda b=bad: cf.create_invalidation(
            DistributionId=ident, InvalidationBatch=_batch(b, ctx.unique_name("sim2real-bad-"))
        ))
        assert (code, msg) == ("InvalidArgument", _INVALID_PATHS_MSG), (
            f"tag item {bad!r} was refused with {code!r}: {msg!r}"
        )

    deadline = time.monotonic() + _LISTING_DEADLINE_S
    found = _listed(cf, ident)
    while good["Id"] not in found and time.monotonic() < deadline:
        time.sleep(2)
        found = _listed(cf, ident)
    assert found == {good["Id"]}, (
        f"{len(found)} invalidation(s) listed, expected only the legal one "
        f"(legal one listed: {good['Id'] in found})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
