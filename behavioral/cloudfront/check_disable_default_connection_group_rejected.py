"""disable-default-connection-group-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-default-connection-group-rejected"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: CloudFront is a global service whose control plane answers in us-east-1.
CF_REGION = "us-east-1"
#: The AWS managed CachingOptimized cache policy.
MANAGED_CACHE_POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The default connection group a first tenant joins cannot be disabled: UpdateConnectionGroup
    with Enabled false is refused and the group still reads enabled, while an own group disables.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ConnectionGroup.html
    """
    cf = ctx.client("cloudfront", region=CF_REGION)
    token = ctx.unique_name("sim2real-dcg-").lower()

    dist_id = _new_tenant_only_distribution(ctx, cf, token)
    tenant_id = _new_tenant(ctx, cf, dist_id, f"{token}-t", f"t.{token}.example.com")

    group_id = cf.get_distribution_tenant(Identifier=tenant_id)["DistributionTenant"].get(
        "ConnectionGroupId", "")
    assert re.fullmatch(r"cg_[A-Za-z0-9]+", group_id), (
        f"the tenant's ConnectionGroupId is shaped {len(group_id)} chars, prefix {group_id[:3]!r}"
    )
    before = cf.get_connection_group(Identifier=group_id)
    group = before["ConnectionGroup"]
    assert group.get("IsDefault") is True, f"the tenant's group reads IsDefault={group.get('IsDefault')!r}"
    assert group.get("Enabled") is True, f"the default group reads Enabled={group.get('Enabled')!r}"
    ipv6 = group.get("Ipv6Enabled")
    ctx.on_cleanup(lambda: _restore_enabled(cf, group_id, ipv6))

    try:
        cf.update_connection_group(Id=group_id, IfMatch=before["ETag"], Enabled=False,
                                   Ipv6Enabled=ipv6)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message"))
    else:
        raise AssertionError("UpdateConnectionGroup disabled the default connection group")
    assert got == (400, "InvalidArgument", "You cannot disable the default connection group."), (
        f"disabling the default connection group answered {got!r}"
    )

    after = cf.get_connection_group(Identifier=group_id)
    assert after["ConnectionGroup"].get("Enabled") is True, (
        f"after the refusal the default group reads Enabled={after['ConnectionGroup'].get('Enabled')!r}"
    )
    assert after["ETag"] == before["ETag"], "the refused update still changed the group's ETag"

    own_id = _new_connection_group(ctx, cf, f"{token}-own")
    ready = _await_deployed(ctx, cf, own_id)
    cf.update_connection_group(Id=own_id, IfMatch=ready["ETag"], Enabled=False)
    own = cf.get_connection_group(Identifier=own_id)["ConnectionGroup"]
    assert (own.get("IsDefault"), own.get("Enabled")) == (False, False), (
        f"an own group read (IsDefault, Enabled)={(own.get('IsDefault'), own.get('Enabled'))!r} "
        "after the same update"
    )


def _wait_s(ctx, floor: float = 60.0) -> float:
    left = ctx.time_left()
    return max(floor, (left if left is not None else 900.0) - 30.0)


def _poll(read, done, budget_s: float, what: str):
    """Read until done(value) holds; raise naming the last value when budget_s runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _await_deployed(ctx, cf, group_id: str) -> dict:
    return _poll(lambda: cf.get_connection_group(Identifier=group_id),
                 lambda r: r["ConnectionGroup"].get("Status") == "Deployed",
                 _wait_s(ctx), f"connection group {group_id} deploying")


def _restore_enabled(cf, group_id: str, ipv6) -> None:
    """Re-enable the default group should the update ever have been accepted."""
    got = cf.get_connection_group(Identifier=group_id)
    if got["ConnectionGroup"].get("Enabled") is False:
        cf.update_connection_group(Id=group_id, IfMatch=got["ETag"], Enabled=True,
                                   Ipv6Enabled=ipv6)


def _new_connection_group(ctx, cf, name: str) -> str:
    group_id = cf.create_connection_group(
        Name=name, Enabled=True, Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )["ConnectionGroup"]["Id"]
    assert re.fullmatch(r"cg_[A-Za-z0-9]+", group_id), (
        f"CreateConnectionGroup returned an id of {len(group_id)} chars, prefix {group_id[:3]!r}"
    )

    def drop() -> None:
        try:
            got = _await_deployed(ctx, cf, group_id)
            etag = got["ETag"]
            if got["ConnectionGroup"].get("Enabled"):
                cf.update_connection_group(Id=group_id, IfMatch=etag, Enabled=False)
                etag = _await_deployed(ctx, cf, group_id)["ETag"]
            cf.delete_connection_group(Id=group_id, IfMatch=etag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFound":
                raise

    ctx.on_cleanup(drop)
    return group_id


def _new_tenant_only_distribution(ctx, cf, token: str) -> str:
    config = {
        "CallerReference": token,
        "Comment": token,
        "Enabled": True,
        "ConnectionMode": "tenant-only",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443,
                                   "OriginProtocolPolicy": "https-only"},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": MANAGED_CACHE_POLICY,
        },
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
    }
    dist_id = cf.create_distribution(DistributionConfig=config)["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _retire_distribution(ctx, cf, dist_id))
    assert re.fullmatch(r"E[0-9A-Z]{10,15}", dist_id), f"distribution id of {len(dist_id)} chars"
    return dist_id


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Disable, wait for Deployed, delete, then read it gone."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
        config, etag = got["DistributionConfig"], got["ETag"]
        if config["Enabled"]:
            config["Enabled"] = False
            cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
        etag = _poll(lambda: cf.get_distribution(Id=dist_id),
                     lambda r: r["Distribution"]["Status"] == "Deployed",
                     _wait_s(ctx), f"distribution {dist_id} deploying")["ETag"]
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


def _new_tenant(ctx, cf, dist_id: str, name: str, domain: str) -> str:
    tenant_id = cf.create_distribution_tenant(
        DistributionId=dist_id, Name=name, Domains=[{"Domain": domain}],
        ManagedCertificateRequest={"ValidationTokenHost": "self-hosted"},
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )["DistributionTenant"]["Id"]
    ctx.on_cleanup(lambda: _retire_tenant(ctx, cf, tenant_id))
    assert re.fullmatch(r"dt_[A-Za-z0-9]+", tenant_id), (
        f"CreateDistributionTenant returned an id of {len(tenant_id)} chars, prefix {tenant_id[:3]!r}"
    )
    return tenant_id


def _retire_tenant(ctx, cf, tenant_id: str) -> None:
    """Disable the tenant, delete it, and read it gone."""
    try:
        got = cf.get_distribution_tenant(Identifier=tenant_id)
        etag = got["ETag"]
        if got["DistributionTenant"].get("Enabled"):
            etag = cf.update_distribution_tenant(Id=tenant_id, IfMatch=etag, Enabled=False)["ETag"]
        cf.delete_distribution_tenant(Id=tenant_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise

    def gone() -> bool:
        try:
            cf.get_distribution_tenant(Identifier=tenant_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFound":
                return True
            raise
        return False

    _poll(gone, bool, _wait_s(ctx), f"tenant {tenant_id} deleting")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
