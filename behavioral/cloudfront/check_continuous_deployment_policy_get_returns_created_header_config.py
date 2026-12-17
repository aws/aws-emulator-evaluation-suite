"""continuous-deployment-policy-get-returns-created-header-config."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "continuous-deployment-policy-get-returns-created-header-config"
GROUP = "representation"
SERVICES = ["cloudfront"]

_DEPLOY_WAIT_S = 1200.0
_POLICY_ID_RE = r"[0-9a-f-]{36}"
# AWS-managed CachingDisabled cache policy, a public id every account can name.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"


def _until_deployed(cf, dist_id):
    """Poll the distribution until its Status is Deployed; return the latest read."""
    deadline = time.monotonic() + _DEPLOY_WAIT_S
    while True:
        got = cf.get_distribution(Id=dist_id)
        if got["Distribution"]["Status"] == "Deployed":
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"distribution not Deployed after {_DEPLOY_WAIT_S}s")
        time.sleep(2)


def _drop_distribution(cf, dist_id):
    """Disable the distribution, wait for the change to deploy, then delete it."""
    try:
        got = _until_deployed(cf, dist_id)
        if got["Distribution"]["DistributionConfig"]["Enabled"]:
            cfg = got["Distribution"]["DistributionConfig"]
            cfg["Enabled"] = False
            cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=cfg)
            got = _until_deployed(cf, dist_id)
        cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


def _drop_policy(cf, policy_id, staging_id):
    """Delete the policy once the staging distribution it names has deployed."""
    try:
        _until_deployed(cf, staging_id)
        etag = cf.get_continuous_deployment_policy(Id=policy_id)["ETag"]
        cf.delete_continuous_deployment_policy(Id=policy_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchContinuousDeploymentPolicy":
            raise


def _primary_config(ref):
    return {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": False,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "site",
                    "DomainName": "www.example.com",
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "https-only",
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "site",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": _CACHING_DISABLED,
        },
    }


def _members(cfg):
    """The policy members a create or update sets, as one comparable tuple."""
    traffic = cfg.get("TrafficConfig") or {}
    header = traffic.get("SingleHeaderConfig") or {}
    weight = traffic.get("SingleWeightConfig") or {}
    sticky = weight.get("SessionStickinessConfig") or {}
    return (
        cfg["Enabled"],
        cfg["StagingDistributionDnsNames"]["Quantity"],
        cfg["StagingDistributionDnsNames"].get("Items"),
        traffic.get("Type"),
        header.get("Header"),
        header.get("Value"),
        weight.get("Weight"),
        sticky.get("IdleTTL"),
        sticky.get("MaximumTTL"),
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetContinuousDeploymentPolicy and its Config read return each member a header-routed create
    set, and after an update to weight routing with stickiness they return the updated members.
    """
    cf = ctx.client("cloudfront")
    ref = ctx.unique_name("sim2real-cdph-")
    made = cf.create_distribution_with_tags(
        DistributionConfigWithTags={
            "DistributionConfig": _primary_config(ref),
            "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
        }
    )
    primary_id = made["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=primary_id: _drop_distribution(cf, d))

    staged = cf.copy_distribution(
        PrimaryDistributionId=primary_id,
        IfMatch=made["ETag"],
        Staging=True,
        CallerReference=f"{ref}-stg",
        Enabled=True,
    )
    staging_id = staged["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=staging_id: _drop_distribution(cf, d))
    staging_dns = staged["Distribution"]["DomainName"]
    assert staged["Distribution"]["DistributionConfig"]["Staging"] is True, (
        f"the copy is not a staging distribution: Staging={staged['Distribution']['DistributionConfig'].get('Staging')!r}"
    )

    header_name = "aws-cf-cd-preview"
    header_value = f"lane-{ref[-8:]}"
    sent = {
        "Enabled": False,
        "StagingDistributionDnsNames": {"Quantity": 1, "Items": [staging_dns]},
        "TrafficConfig": {
            "Type": "SingleHeader",
            "SingleHeaderConfig": {"Header": header_name, "Value": header_value},
        },
    }
    created = cf.create_continuous_deployment_policy(ContinuousDeploymentPolicyConfig=sent)
    policy_id = created["ContinuousDeploymentPolicy"]["Id"]
    ctx.on_cleanup(lambda p=policy_id, s=staging_id: _drop_policy(cf, p, s))
    assert re.fullmatch(_POLICY_ID_RE, policy_id), f"create returned Id {policy_id!r}"
    want = _members(sent)

    got = cf.get_continuous_deployment_policy(Id=policy_id)
    policy = got["ContinuousDeploymentPolicy"]
    assert policy["Id"] == policy_id, f"get returned Id {policy['Id']!r}, created {policy_id!r}"
    read = _members(policy["ContinuousDeploymentPolicyConfig"])
    assert read == want, f"GetContinuousDeploymentPolicy returned {read!r}, create sent {want!r}"
    config_only = cf.get_continuous_deployment_policy_config(Id=policy_id)
    read_config = _members(config_only["ContinuousDeploymentPolicyConfig"])
    assert read_config == want, f"GetContinuousDeploymentPolicyConfig returned {read_config!r}, sent {want!r}"

    changed = {
        "Enabled": False,
        "StagingDistributionDnsNames": {"Quantity": 1, "Items": [staging_dns]},
        "TrafficConfig": {
            "Type": "SingleWeight",
            "SingleWeightConfig": {
                "Weight": 0.05,
                "SessionStickinessConfig": {"IdleTTL": 300, "MaximumTTL": 600},
            },
        },
    }
    # A policy naming a staging distribution changes only once that distribution has deployed.
    _until_deployed(cf, staging_id)
    cf.update_continuous_deployment_policy(
        Id=policy_id, IfMatch=got["ETag"], ContinuousDeploymentPolicyConfig=changed
    )
    after = _members(
        cf.get_continuous_deployment_policy(Id=policy_id)["ContinuousDeploymentPolicy"][
            "ContinuousDeploymentPolicyConfig"
        ]
    )
    assert after == _members(changed), (
        f"after the update GetContinuousDeploymentPolicy returned {after!r}, update sent {_members(changed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
