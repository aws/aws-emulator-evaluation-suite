"""create-distribution-cache-behaviors-items-missing-for-nonzero-quantity-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-distribution-cache-behaviors-items-missing-for-nonzero-quantity-rejected"
GROUP = "distribution-validation"
SERVICES = ["cloudfront"]

#: A disabled distribution is deletable only once its creation has deployed; teardown waits this long.
_DEPLOY_WAIT_S = 1200


def _config(reference: str, cache_behaviors: dict) -> dict:
    return {
        "CallerReference": reference,
        "Comment": reference,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web-origin",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web-origin",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
        "CacheBehaviors": cache_behaviors,
    }


def _retire(cf, dist_id: str) -> None:
    """Wait until the disabled distribution has deployed, then delete it; a failure raises."""
    deadline = time.monotonic() + _DEPLOY_WAIT_S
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
            raise AssertionError(
                f"distribution still {got['Distribution']['Status']!r} after {_DEPLOY_WAIT_S}s"
            )
        # poll-interval: a distribution deploys over minutes, so a faster poll only adds calls
        time.sleep(15)


def _comments(cf) -> set[str]:
    seen: set[str] = set()
    for page in cf.get_paginator("list_distributions").paginate():
        for item in page["DistributionList"].get("Items", []):
            seen.add(item["Comment"])
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateDistribution refuses CacheBehaviors with Quantity 1 and no Items as InconsistentQuantities,
    creating nothing, while Quantity 0 with Items omitted is accepted and reads back as zero behaviors.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CacheBehaviors.html
    """
    cf = ctx.client("cloudfront")
    reference = ctx.unique_name("sim2real-cbqty-")
    declared = 1

    try:
        accepted = cf.create_distribution(
            DistributionConfig=_config(reference, {"Quantity": declared}))
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda d=accepted["Distribution"]["Id"]: _retire(cf, d))
        raise AssertionError(
            "CacheBehaviors Quantity 1 with no Items was accepted as distribution "
            f"{accepted['Distribution']['Id']!r}"
        )
    mismatch = (f"The specified quantity of CacheBehaviors ({declared}) does not match the actual "
                "quantity supplied (0).")
    code, message = refusal
    assert (code, message) == ("InconsistentQuantities", mismatch), (
        f"CacheBehaviors Quantity 1 with no Items was refused as {refusal!r}"
    )
    assert reference not in _comments(cf), "the refused request still left a distribution behind"

    created = cf.create_distribution(DistributionConfig=_config(reference, {"Quantity": 0}))
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _retire(cf, d))
    assert created["Distribution"]["DistributionConfig"]["CallerReference"] == reference, (
        "the accepted distribution carries another CallerReference: "
        f"{created['Distribution']['DistributionConfig']['CallerReference']!r}"
    )

    stored = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]
    assert stored["CacheBehaviors"] == {"Quantity": 0}, (
        f"GetDistributionConfig reads CacheBehaviors {stored['CacheBehaviors']!r}, expected Quantity 0"
    )
    assert stored["DefaultCacheBehavior"]["TargetOriginId"] == "web-origin", (
        f"the default behavior targets {stored['DefaultCacheBehavior']['TargetOriginId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
