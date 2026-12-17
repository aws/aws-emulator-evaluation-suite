"""create-distribution-etag-is-the-current-version-for-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-distribution-etag-is-the-current-version-for-update"
GROUP = "distribution-versioning"
SERVICES = ["cloudfront"]

#: The AWS managed CachingDisabled cache policy, a public id every account can attach.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
#: Upper bound on a distribution settling to Deployed before it can be deleted.
_SETTLE_S = 1200


def _distribution_config(ref: str) -> dict:
    """A disabled distribution with one custom origin that never serves traffic."""
    return {
        "CallerReference": ref,
        "Comment": f"{ref} v1",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "primary",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443,
                                   "OriginProtocolPolicy": "https-only"},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "primary",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": _CACHING_DISABLED,
        },
    }


def _settle_and_delete(cf, dist_id: str) -> None:
    """Wait for the disabled distribution to reach Deployed, then delete it by its current ETag."""
    deadline = time.monotonic() + _SETTLE_S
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
                f"distribution still {got['Distribution']['Status']!r} after {_SETTLE_S}s"
            )
        # poll-interval: a disabled distribution takes minutes to settle; 10 s keeps the reads few.
        time.sleep(10)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused, but it returned {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """The ETag CreateDistribution returns is the version both reads report and UpdateDistribution
    accepts as If-Match with no read between; once that update lands, the same ETag is refused.
    """
    cf = ctx.client("cloudfront")
    ref = ctx.unique_name("sim2real-cfetag-")
    created = cf.create_distribution(DistributionConfig=_distribution_config(ref))
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda i=dist_id: _settle_and_delete(cf, i))
    assert isinstance(dist_id, str) and re.fullmatch(r"E[A-Z0-9]{8,20}", dist_id), (
        f"CreateDistribution returned an id of {len(str(dist_id))} characters, not an E-prefixed "
        "uppercase alphanumeric distribution id"
    )
    create_etag = created["ETag"]
    assert isinstance(create_etag, str) and create_etag, (
        f"CreateDistribution returned ETag {create_etag!r}, expected a non-empty version token"
    )
    assert created["Location"].endswith(f"/distribution/{dist_id}"), (
        f"CreateDistribution's Location does not end in the new id: {created['Location']!r}"
    )

    read_etag = cf.get_distribution(Id=dist_id)["ETag"]
    config_read = cf.get_distribution_config(Id=dist_id)
    assert read_etag == create_etag and config_read["ETag"] == create_etag, (
        "GetDistribution and GetDistributionConfig must report the created version: "
        f"same as create? {read_etag == create_etag}, {config_read['ETag'] == create_etag}"
    )

    cfg = config_read["DistributionConfig"]
    cfg["Comment"] = f"{ref} v2"
    updated = cf.update_distribution(Id=dist_id, IfMatch=create_etag, DistributionConfig=cfg)
    update_etag = updated["ETag"]
    assert isinstance(update_etag, str) and update_etag and update_etag != create_etag, (
        "UpdateDistribution must return a new, different version token; "
        f"non-empty={bool(update_etag)}, same as create={update_etag == create_etag}"
    )

    cfg["Comment"] = f"{ref} v3"
    got = _refusal(
        lambda: cf.update_distribution(Id=dist_id, IfMatch=create_etag, DistributionConfig=cfg)
    )
    want = ("PreconditionFailed",
            "The request failed because it didn't meet the preconditions in one or more "
            "request-header fields.")
    assert got == want, f"an update naming the created ETag after it was superseded gave {got!r}"

    after = cf.get_distribution_config(Id=dist_id)
    assert after["DistributionConfig"]["Comment"] == f"{ref} v2", (
        f"the refused update changed the comment to {after['DistributionConfig']['Comment']!r}"
    )
    assert after["ETag"] == update_etag, (
        "after the refused update the current version must still be the one the update returned: "
        f"{after['ETag'] == update_etag}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
