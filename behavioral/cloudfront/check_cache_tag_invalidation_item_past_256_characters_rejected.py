"""cache-tag-invalidation-item-past-256-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-tag-invalidation-item-past-256-characters-rejected"
GROUP = "invalidation"
SERVICES = ["cloudfront"]

#: AWS's managed CachingOptimized cache policy.
_MANAGED_CACHE_POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"
_TAG_HEADER = "x-sim2real-cache-tag"
_TAG_MAX = 256
_BAD_PATHS = "Your request contains one or more invalid invalidation paths."
#: A disabled distribution deletes only after its last change deploys, which takes minutes.
_DEPLOY_WAIT_S = 1200
_LIST_WAIT_S = 120


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _drop_distribution(cf, dist_id: str) -> None:
    """Delete the disabled distribution once it reports Deployed; a missing one is done."""
    deadline = time.monotonic() + _DEPLOY_WAIT_S
    pause = 2.0  # back off: a ready target answers at once, a deploy takes minutes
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
            raise AssertionError(f"distribution still {got['Distribution']['Status']!r} at deadline")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _invalidation_ids(cf, dist_id: str) -> set[str]:
    ids: set[str] = set()
    for page in cf.get_paginator("list_invalidations").paginate(DistributionId=dist_id):
        ids |= {i["Id"] for i in page["InvalidationList"].get("Items", [])}
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cache-tag invalidation item may name a tag of up to 256 characters: one more is refused
    with InvalidArgument and records no invalidation, while the 256-character tag is accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/invalidation-by-tags.html
    """
    cf = ctx.client("cloudfront")
    config = {
        "CallerReference": ctx.unique_name("sim2real-tagmax-"),
        "Comment": "sim2real cache tag length bound",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web",
            "DomainName": "example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _MANAGED_CACHE_POLICY,
        },
        "CacheTagConfig": {"HeaderName": _TAG_HEADER},
    }
    dist_id = cf.create_distribution(DistributionConfig=config)["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _drop_distribution(cf, d))

    at_limit = "#" + "k" * _TAG_MAX
    accepted = cf.create_invalidation(DistributionId=dist_id, InvalidationBatch={
        "Paths": {"Quantity": 1, "Items": [at_limit]},
        "CallerReference": ctx.unique_name("sim2real-inv-"),
    })["Invalidation"]
    read = cf.get_invalidation(DistributionId=dist_id, Id=accepted["Id"])["Invalidation"]
    assert read["InvalidationBatch"]["Paths"]["Items"] == [at_limit], (
        f"the {_TAG_MAX}-character tag read back as {read['InvalidationBatch']['Paths']!r}"
    )

    past_limit = "#" + "k" * (_TAG_MAX + 1)
    code, msg = _refusal(lambda: cf.create_invalidation(DistributionId=dist_id, InvalidationBatch={
        "Paths": {"Quantity": 1, "Items": [past_limit]},
        "CallerReference": ctx.unique_name("sim2real-inv-"),
    }))
    assert code == "InvalidArgument", f"a {_TAG_MAX + 1}-character tag was refused with {code!r}"
    assert msg == _BAD_PATHS, f"the {_TAG_MAX + 1}-character tag refusal said {msg!r}"

    deadline = time.monotonic() + _LIST_WAIT_S
    ids = _invalidation_ids(cf, dist_id)
    while accepted["Id"] not in ids and time.monotonic() < deadline:
        time.sleep(2)
        ids = _invalidation_ids(cf, dist_id)
    assert ids == {accepted["Id"]}, (
        f"the distribution lists {len(ids)} invalidation(s), expected only the accepted one: "
        f"accepted listed={accepted['Id'] in ids}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
