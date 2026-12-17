"""associate-alias-to-multi-tenant-distribution-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-alias-to-multi-tenant-distribution-rejected"
GROUP = "aliases"
SERVICES = ["cloudfront"]

#: AWS-managed CachingOptimized cache policy, a public id every account can name.
_MANAGED_POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution deletes only once disabled and deployed; teardown waits up to this long.
_DEPLOY_WAIT_S = 1200


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _base_config(ref: str) -> dict:
    return {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _MANAGED_POLICY,
        },
    }


def _make(ctx, cf, config: dict) -> str:
    dist_id = cf.create_distribution(DistributionConfig=config)["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _drop_distribution(cf, d))
    return dist_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateAlias supports only standard distributions: a multi-tenant target is refused,
    while a standard target gets past that check, and the multi-tenant one gains no alias.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/alternate-domain-names-move-options.html
    """
    cf = ctx.client("cloudfront")
    standard = _make(ctx, cf, _base_config(ctx.unique_name("sim2real-std-")))

    tenant_cfg = _base_config(ctx.unique_name("sim2real-mt-"))
    tenant_cfg["ConnectionMode"] = "tenant-only"
    tenant_cfg["TenantConfig"] = {"ParameterDefinitions": [{
        "Name": "site",
        "Definition": {"StringSchema": {"Comment": "site", "DefaultValue": "main", "Required": False}},
    }]}
    multi = _make(ctx, cf, tenant_cfg)
    alias = f"{ctx.unique_name('sim2real-alias-')}.example.com".lower()

    got = _refusal(lambda: cf.associate_alias(TargetDistributionId=multi, Alias=alias))
    assert got == (
        "InvalidArgument", "You can't specify the Alias field for a multi-tenant distribution."
    ), f"multi-tenant target answered {got!r}"

    # The legal neighbour: the same alias against a standard target is judged on the alias itself.
    got = _refusal(lambda: cf.associate_alias(TargetDistributionId=standard, Alias=alias))
    assert got == (
        "InvalidArgument", "The parameter Alias contains one or more parameters that are not valid."
    ), f"standard target answered {got!r}"

    cfg = cf.get_distribution_config(Id=multi)["DistributionConfig"]
    assert cfg["ConnectionMode"] == "tenant-only", f"connection mode {cfg['ConnectionMode']!r}"
    aliases = (cfg.get("Aliases") or {}).get("Items", [])
    assert alias not in aliases, f"the refused alias was attached: {aliases!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
