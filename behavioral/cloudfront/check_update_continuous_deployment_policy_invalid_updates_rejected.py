"""update-continuous-deployment-policy-invalid-updates-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-continuous-deployment-policy-invalid-updates-rejected"
GROUP = "validation"
SERVICES = ["cloudfront"]

# AWS managed cache policy "Managed-CachingOptimized", a public id every account can name.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
_TAG = {"Items": [{"Key": "sim2real", "Value": CHECK}]}


def _wait_budget(ctx, cap_s: float, floor_s: float = 60.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 30.0))


def _policy_config(domains: list[str], weight: float, quantity: int | None = None) -> dict:
    return {
        "Enabled": False,
        "StagingDistributionDnsNames": {
            "Quantity": len(domains) if quantity is None else quantity,
            "Items": domains,
        },
        "TrafficConfig": {"Type": "SingleWeight", "SingleWeightConfig": {"Weight": weight}},
    }


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what was stored."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(
        f"expected a refusal, but the update was accepted: {result.get('ContinuousDeploymentPolicy')!r}"
    )


def _settled(call, cf, policy_id: str, attempts: int = 8):
    """Run ``call(etag)`` with the policy's current ETag, retrying while a fresh policy settles."""
    delay = 2.0
    for attempt in range(attempts):
        etag = cf.get_continuous_deployment_policy_config(Id=policy_id)["ETag"]
        try:
            return call(etag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PreconditionFailed" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _delete_policy(cf, policy_id: str) -> None:
    try:
        _settled(
            lambda etag: cf.delete_continuous_deployment_policy(Id=policy_id, IfMatch=etag),
            cf,
            policy_id,
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchContinuousDeploymentPolicy":
            raise


def _disable_distribution(cf, dist_id: str) -> None:
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    conf = got["DistributionConfig"]
    if conf["Enabled"]:
        conf["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=conf)


def _delete_distributions(ctx, cf, dist_ids: list[str]) -> None:
    """Disable every distribution, wait for each to deploy, delete it and wait until it is gone."""
    for dist_id in dist_ids:
        _disable_distribution(cf, dist_id)
    deadline = time.monotonic() + _wait_budget(ctx, 1500.0)
    pending = list(dist_ids)
    while pending:
        for dist_id in list(pending):
            try:
                got = cf.get_distribution(Id=dist_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchDistribution":
                    raise
                pending.remove(dist_id)
                continue
            if got["Distribution"]["Status"] == "Deployed" and not (
                got["Distribution"]["DistributionConfig"]["Enabled"]
            ):
                cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} distribution(s) were not deleted in time")
        # poll-interval: a distribution takes minutes to deploy; reads are spaced to stay light.
        time.sleep(15)


def _wait_deployed(ctx, cf, dist_ids: list[str]) -> None:
    """Poll until every distribution reads Deployed; a policy update waits on its staging edits."""
    deadline = time.monotonic() + _wait_budget(ctx, 1200.0)
    delay = 2.0
    while True:
        status = {d: cf.get_distribution(Id=d)["Distribution"]["Status"] for d in dist_ids}
        if all(v == "Deployed" for v in status.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"distributions never all deployed: {sorted(status.values())!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _create_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cf-cdpx-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    return bucket


def _delete_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateContinuousDeploymentPolicy refuses mismatched quantities, a weight above 15%, a missing
    or stale If-Match, a staging distribution another policy holds and a deleted policy, each with
    its own code, while the legal neighbour of each update is accepted and nothing refused is stored.
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    bucket = _create_bucket(ctx, s3)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))

    primary = cf.create_distribution_with_tags(
        DistributionConfigWithTags={
            "DistributionConfig": {
                "CallerReference": ctx.unique_name("sim2real-cf-cdpx-p-"),
                "Comment": "continuous deployment primary",
                "Enabled": False,
                "Origins": {
                    "Quantity": 1,
                    "Items": [
                        {
                            "Id": "bucket-origin",
                            "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                            "S3OriginConfig": {"OriginAccessIdentity": ""},
                        }
                    ],
                },
                "DefaultCacheBehavior": {
                    "TargetOriginId": "bucket-origin",
                    "ViewerProtocolPolicy": "https-only",
                    "CachePolicyId": _CACHING_OPTIMIZED,
                },
            },
            "Tags": _TAG,
        }
    )
    primary_id = primary["Distribution"]["Id"]
    dist_ids = [primary_id]
    ctx.on_cleanup(lambda: _delete_distributions(ctx, cf, dist_ids))

    staging_domains = []
    for label in ("a", "b"):
        etag = cf.get_distribution_config(Id=primary_id)["ETag"]
        copy = cf.copy_distribution(
            PrimaryDistributionId=primary_id,
            IfMatch=etag,
            Staging=True,
            Enabled=True,
            CallerReference=ctx.unique_name(f"sim2real-cf-cdpx-{label}-"),
        )
        staging_id = copy["Distribution"]["Id"]
        dist_ids.append(staging_id)
        ctx.on_cleanup(lambda sid=staging_id: _disable_distribution(cf, sid))
        staging_domains.append(copy["Distribution"]["DomainName"])
    domain_a, domain_b = staging_domains

    held = cf.create_continuous_deployment_policy(
        ContinuousDeploymentPolicyConfig=_policy_config([domain_a], 0.1)
    )
    held_id = held["ContinuousDeploymentPolicy"]["Id"]
    ctx.on_cleanup(lambda: _delete_policy(cf, held_id))

    created = cf.create_continuous_deployment_policy(
        ContinuousDeploymentPolicyConfig=_policy_config([domain_b], 0.1)
    )
    policy_id = created["ContinuousDeploymentPolicy"]["Id"]
    ctx.on_cleanup(lambda: _delete_policy(cf, policy_id))
    create_etag = created["ETag"]
    _wait_deployed(ctx, cf, dist_ids[1:])

    # Positive control: the documented ceiling of 15% is accepted.
    updated = _settled(
        lambda etag: cf.update_continuous_deployment_policy(
            Id=policy_id, IfMatch=etag, ContinuousDeploymentPolicyConfig=_policy_config([domain_b], 0.15)
        ),
        cf,
        policy_id,
    )
    current = updated["ETag"]
    assert current != create_etag, f"an accepted update kept the create ETag {create_etag!r}"

    got = {
        "quantity": _refusal(
            lambda: cf.update_continuous_deployment_policy(
                Id=policy_id,
                IfMatch=current,
                ContinuousDeploymentPolicyConfig=_policy_config([domain_b], 0.15, quantity=2),
            )
        ),
        "weight": _refusal(
            lambda: cf.update_continuous_deployment_policy(
                Id=policy_id, IfMatch=current, ContinuousDeploymentPolicyConfig=_policy_config([domain_b], 0.16)
            )
        ),
        "no_if_match": _refusal(
            lambda: cf.update_continuous_deployment_policy(
                Id=policy_id, ContinuousDeploymentPolicyConfig=_policy_config([domain_b], 0.05)
            )
        ),
        "stale_if_match": _refusal(
            lambda: cf.update_continuous_deployment_policy(
                Id=policy_id, IfMatch=create_etag, ContinuousDeploymentPolicyConfig=_policy_config([domain_b], 0.05)
            )
        ),
        "held_staging": _refusal(
            lambda: cf.update_continuous_deployment_policy(
                Id=policy_id, IfMatch=current, ContinuousDeploymentPolicyConfig=_policy_config([domain_a], 0.15)
            )
        ),
    }

    stored = cf.get_continuous_deployment_policy_config(Id=policy_id)
    assert stored["ETag"] == current, (
        f"a refused update changed the policy's ETag from {current!r} to {stored['ETag']!r}"
    )
    cfg = stored["ContinuousDeploymentPolicyConfig"]
    assert cfg["StagingDistributionDnsNames"]["Items"] == [domain_b], (
        f"staging names changed after refusals: {cfg['StagingDistributionDnsNames']!r}"
    )
    assert cfg["TrafficConfig"]["SingleWeightConfig"]["Weight"] == 0.15, (
        f"weight changed after refusals: {cfg['TrafficConfig']!r}"
    )

    # Once the holding policy is gone, the same move to its staging distribution is accepted.
    _delete_policy(cf, held_id)
    _wait_deployed(ctx, cf, dist_ids[1:])
    moved = _settled(
        lambda etag: cf.update_continuous_deployment_policy(
            Id=policy_id, IfMatch=etag, ContinuousDeploymentPolicyConfig=_policy_config([domain_a], 0.15)
        ),
        cf,
        policy_id,
    )
    reread = cf.get_continuous_deployment_policy(Id=policy_id)
    names = reread["ContinuousDeploymentPolicy"]["ContinuousDeploymentPolicyConfig"][
        "StagingDistributionDnsNames"
    ]["Items"]
    assert names == [domain_a], f"after the holder was deleted the move read back {names!r}"

    cf.delete_continuous_deployment_policy(Id=policy_id, IfMatch=moved["ETag"])
    got["deleted"] = _refusal(
        lambda: cf.update_continuous_deployment_policy(
            Id=policy_id, IfMatch=moved["ETag"], ContinuousDeploymentPolicyConfig=_policy_config([domain_a], 0.1)
        )
    )
    assert got["quantity"] == (
        "InconsistentQuantities",
        "The specified quantity of StagingDistributionDnsNames (2) does not match the actual "
        "quantity supplied (1).",
    ), f"mismatched Quantity: {got!r}"
    assert got["weight"] == (
        "InvalidArgument",
        "The parameter Weight is higher than the maximum allowed value.",
    ), f"weight 0.16: {got!r}"
    assert got["no_if_match"] == (
        "InvalidIfMatchVersion",
        "The If-Match version is missing or not valid for the resource.",
    ), f"no If-Match: {got!r}"
    assert got["stale_if_match"] == (
        "PreconditionFailed",
        "The request failed because it didn't meet the preconditions for this operation.",
    ), f"stale If-Match: {got!r}"
    assert got["held_staging"] == (
        "StagingDistributionInUse",
        "One or more staging distributions are associated with another continuous deployment "
        "policy in your account.",
    ), f"held staging: {got!r}"
    assert got["deleted"] == (
        "NoSuchContinuousDeploymentPolicy",
        "The specified continuous deployment policy does not exist.",
    ), f"deleted policy: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
