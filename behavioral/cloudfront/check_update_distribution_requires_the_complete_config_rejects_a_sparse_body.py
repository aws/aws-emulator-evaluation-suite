"""update-distribution-requires-the-complete-config-rejects-a-sparse-body."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-distribution-requires-the-complete-config-rejects-a-sparse-body"
GROUP = "distribution-config"
SERVICES = ["cloudfront"]

#: Optional top-level settings the create declares away from their defaults.
_DECLARED = {"PriceClass": "PriceClass_100", "HttpVersion": "http1.1", "IsIPV6Enabled": False,
             "DefaultRootObject": "index.html"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDistribution demands the COMPLETE current DistributionConfig, not a merge: a body missing
    even one top-level setting is rejected naming that setting, and only echoing GetDistributionConfig's
    full object back (with just the wanted field changed) lets the update land.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateDistribution.html
    """
    cf = ctx.client("cloudfront")
    ref = ctx.unique_name("sim2real-cf-")
    created = cf.create_distribution(
        DistributionConfig={**_distribution_config(ref, False), **_DECLARED})
    did = created["Distribution"]["Id"]
    cf.tag_resource(
        Resource=created["Distribution"]["ARN"],
        Tags={"Items": [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real:prefix", "Value": "sim2real-behav"}]},
    )
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))

    before = cf.get_distribution_config(Id=did)
    stored = {k: before["DistributionConfig"].get(k) for k in _DECLARED}
    assert stored == _DECLARED, f"the create stored {stored!r}, declared {_DECLARED!r}"

    partial = {k: v for k, v in _distribution_config(ref, False).items() if k not in _DECLARED}
    partial["Comment"] = "sim2real partial update"
    code, message = _error(
        lambda: cf.update_distribution(Id=did, IfMatch=before["ETag"], DistributionConfig=partial))
    assert (code, message) == ("IllegalUpdate", "Price class is missing for the resource"), (code, message)

    unchanged = cf.get_distribution_config(Id=did)
    assert unchanged["ETag"] == before["ETag"], "a rejected UpdateDistribution must not rotate the ETag"
    stored_after_reject = {k: unchanged["DistributionConfig"].get(k) for k in _DECLARED}
    assert stored_after_reject == _DECLARED, (
        f"a rejected update changed the stored config to {stored_after_reject!r}"
    )

    full = dict(unchanged["DistributionConfig"])
    full["Comment"] = "sim2real replaced config"
    updated = cf.update_distribution(Id=did, IfMatch=before["ETag"], DistributionConfig=full)
    assert updated["ETag"] != before["ETag"], "an accepted UpdateDistribution kept the old ETag"

    read = cf.get_distribution(Id=did)
    cfg = read["Distribution"]["DistributionConfig"]
    assert cfg["Comment"] == "sim2real replaced config", f"the update's Comment did not land: {cfg['Comment']!r}"
    reread = {k: cfg.get(k) for k in _DECLARED}
    assert reread == _DECLARED, f"the resupplied settings read back {reread!r}, declared {_DECLARED!r}"
    assert read["ETag"] == updated["ETag"], "GetDistribution reports a different ETag than the update returned"


# ===== helpers =====
#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: takes minutes. The teardown polls for that.
_DEPLOYED_DEADLINE_S = 900


def _distribution_config(ref: str, enabled: bool) -> dict:
    return {
        "CallerReference": ref,
        "Comment": "sim2real update-distribution check",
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


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS.

    Success is the strongest signal a negative check can get (the target accepted what real AWS
    refuses), so it must not be converted into a falsy code that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
