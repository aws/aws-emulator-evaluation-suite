"""distribution-caller-reference-rejects-reuse-and-change."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-caller-reference-rejects-reuse-and-change"
GROUP = "distribution-identity"
SERVICES = ["cloudfront"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDistribution's CallerReference idempotent-replay window is a one-time, as-created
    privilege: it works before any UpdateDistribution, but a single update closes it forever, so
    even resending the distribution's own CURRENT config under that reference is now DistributionAlreadyExists."""
    cf = ctx.client("cloudfront")
    ref = ctx.unique_name("sim2real-cf-")
    original_cfg = _distribution_config(ref, "sim2real original")
    created = _create_distribution_with_tags(cf, original_cfg)
    did = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    assert created["Distribution"]["DistributionConfig"]["CallerReference"] == ref, (
        f"CreateDistribution must echo back the CallerReference it was given, got "
        f"{created['Distribution']['DistributionConfig']['CallerReference']!r}"
    )

    # Positive control: before any update, the reference's idempotent-replay window is open.
    pristine_replay = _create_distribution_with_tags(cf, original_cfg)
    pristine_id = pristine_replay["Distribution"]["Id"]
    if pristine_id != did:
        ctx.on_cleanup(lambda: _delete_distribution(ctx, pristine_id))
    assert pristine_id == did, (
        f"replaying the pristine, unmodified create request under {ref!r} minted {pristine_id!r}; "
        f"the original is {did!r}"
    )

    # Break: one update is enough to close that window, permanently.
    before = cf.get_distribution_config(Id=did)
    drifted_cfg = dict(before["DistributionConfig"])
    drifted_cfg["Comment"] = "sim2real drifted"
    cf.update_distribution(Id=did, IfMatch=before["ETag"], DistributionConfig=drifted_cfg)

    drifted = cf.get_distribution_config(Id=did)
    assert drifted["DistributionConfig"]["Comment"] == "sim2real drifted", (
        f"the update must persist before the post-update replay is attempted, got "
        f"{drifted['DistributionConfig']['Comment']!r}"
    )

    # Attempt: replay the reference with the distribution's own CURRENT config, fetched fresh —
    # not a stale or guessed body, exactly what GetDistributionConfig reports right now.
    def _post_update_replay():
        resp = _create_distribution_with_tags(cf, dict(drifted["DistributionConfig"]))
        ctx.on_cleanup(lambda: _delete_distribution(ctx, resp["Distribution"]["Id"]))

    error = _error_response(_post_update_replay)
    expected_message = (
        "The caller reference that you are using to create a distribution is associated with "
        f"another distribution. Already exists: {did}"
    )
    assert (error["Code"], error["Message"]) == ("DistributionAlreadyExists", expected_message), (
        f"replaying {ref!r} with its own current config after an update returned "
        f"{(error['Code'], error['Message'])!r}, expected "
        f"{('DistributionAlreadyExists', expected_message)!r}"
    )

    # Effect absent, at an independent read: the rejected post-update replay neither minted a
    # second distribution nor disturbed the update it was issued against.
    ids = _list_distribution_ids(cf)
    assert ids.count(did) == 1, (
        f"expected exactly one distribution {did!r} after the rejected post-update replay, saw it "
        f"{ids.count(did)} times"
    )
    after = cf.get_distribution_config(Id=did)
    assert after["DistributionConfig"]["Comment"] == "sim2real drifted", (
        "the rejected post-update replay must not disturb the live config: expected the drifted "
        f"comment, got {after['DistributionConfig']['Comment']!r}"
    )


# ===== plumbing (self-contained) =====
#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: on real AWS is minutes. The teardown polls for that; declaring it here also lifts the suite's
#: per-check and cleanup budgets above the minutes it costs.
_DEPLOYED_DEADLINE_S = 900

#: Not-found codes a teardown treats as "already gone", never as a failed delete.
_NOT_FOUND_CODES = frozenset({"NoSuchDistribution"})


def _create_distribution_with_tags(cf, config: dict) -> dict:
    """CreateDistributionWithTags, tagged so a tag search finds any leftover."""
    return cf.create_distribution_with_tags(
        DistributionConfigWithTags={
            "DistributionConfig": config,
            "Tags": {"Items": [{"Key": "sim2real-check", "Value": CHECK}]},
        }
    )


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


def _delete_distribution(ctx, did: str) -> None:
    """Disable (if needed), wait for the change to deploy, delete. A failed delete raises."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    try:
        while True:
            got = cf.get_distribution(Id=did)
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
                raise AssertionError(
                    f"cloudfront distribution {did} not deletable within {_DEPLOYED_DEADLINE_S}s "
                    f"(status {dist['Status']!r})"
                )
            time.sleep(10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _NOT_FOUND_CODES:
            return
        raise


def _list_distribution_ids(cf) -> list[str]:
    """Walk ListDistributions completely; an independent read distinct from CreateDistribution."""
    ids: list[str] = []
    marker = None
    for _ in range(30):
        kwargs = {"MaxItems": "100"}
        if marker:
            kwargs["Marker"] = marker
        resp = cf.list_distributions(**kwargs)
        listing = resp["DistributionList"]
        ids.extend(item["Id"] for item in listing.get("Items") or [])
        if listing.get("IsTruncated") and listing.get("NextMarker"):
            marker = listing["NextMarker"]
        else:
            break
    return ids


def _error_response(fn) -> dict:
    """The AWS ``Error`` dict fn() raises; raises itself when the call SUCCEEDS.

    Success is the strongest signal a negative check can get (the target accepted what real AWS
    refuses), so it must not turn into a falsy code that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
