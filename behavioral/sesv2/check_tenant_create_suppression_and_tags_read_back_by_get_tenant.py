"""tenant-create-suppression-and-tags-read-back-by-get-tenant."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-create-suppression-and-tags-read-back-by-get-tenant"
GROUP = "tenants"
SERVICES = ["sesv2"]


def _drop_tenant(sesv2, name: str):
    def undo() -> None:
        try:
            sesv2.delete_tenant(TenantName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _by_key(tag_list):
    return sorted(tag_list, key=lambda t: t["Key"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTenant returns the TenantName, Tags and SuppressionAttributes CreateTenant set, while a
    tenant created without SuppressionAttributes reads back no suppression scope or reasons.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/sending-email-suppression-list-tenant-level-configure.html
    """
    sesv2 = ctx.client("sesv2")

    scoped = ctx.unique_name("sim2real-tns-")
    scoped_tags = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "tier", "Value": "bounce-only"},
    ]
    created = sesv2.create_tenant(
        TenantName=scoped,
        Tags=scoped_tags,
        SuppressionAttributes={"SuppressionScope": "TENANT", "SuppressedReasons": ["BOUNCE"]},
    )
    ctx.on_cleanup(_drop_tenant(sesv2, scoped))
    tenant_arn = created["TenantArn"]
    assert re.fullmatch(
        rf"arn:[a-z-]+:ses:{re.escape(ctx.region)}:{ctx.account}:tenant/{re.escape(scoped)}/[A-Za-z0-9-]+",
        tenant_arn,
    ), f"CreateTenant TenantArn has an unexpected form: {tenant_arn!r}"
    tenant_id = created["TenantId"]
    assert isinstance(tenant_id, str) and re.fullmatch(r"tn-[0-9a-f]{20,32}", tenant_id), (
        f"CreateTenant TenantId has an unexpected form: {tenant_id!r}"
    )
    assert tenant_arn.endswith("/" + tenant_id), (
        f"the TenantArn {tenant_arn!r} does not end with the TenantId CreateTenant returned"
    )

    plain = ctx.unique_name("sim2real-tnp-")
    sesv2.create_tenant(TenantName=plain, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop_tenant(sesv2, plain))

    got = sesv2.get_tenant(TenantName=scoped)["Tenant"]
    assert got["TenantName"] == scoped, f"GetTenant TenantName = {got['TenantName']!r}, expected {scoped!r}"
    assert got["TenantId"] == tenant_id, "GetTenant TenantId differs from the one CreateTenant returned"
    assert got["TenantArn"] == tenant_arn, "GetTenant TenantArn differs from the one CreateTenant returned"
    assert _by_key(got.get("Tags", [])) == _by_key(scoped_tags), (
        f"GetTenant Tags = {got.get('Tags')!r}, the create set {scoped_tags!r}"
    )
    suppression = got.get("SuppressionAttributes", {})
    assert suppression.get("SuppressionScope") == "TENANT", (
        f"GetTenant SuppressionScope = {suppression.get('SuppressionScope')!r}, the create set 'TENANT'"
    )
    assert suppression.get("SuppressedReasons") == ["BOUNCE"], (
        f"GetTenant SuppressedReasons = {suppression.get('SuppressedReasons')!r}, the create set ['BOUNCE']"
    )

    default = sesv2.get_tenant(TenantName=plain)["Tenant"]
    assert default["TenantName"] == plain, f"GetTenant TenantName = {default['TenantName']!r}, expected {plain!r}"
    default_suppression = default.get("SuppressionAttributes", {})
    assert "SuppressionScope" not in default_suppression, (
        "a tenant created without SuppressionAttributes reads back no SuppressionScope, "
        f"but GetTenant returned {default_suppression!r}"
    )
    assert "SuppressedReasons" not in default_suppression, (
        "a tenant created without SuppressionAttributes reads back no SuppressedReasons, "
        f"but GetTenant returned {default_suppression!r}"
    )
    assert default["TenantId"] != tenant_id, "two tenants created under different names share a TenantId"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
