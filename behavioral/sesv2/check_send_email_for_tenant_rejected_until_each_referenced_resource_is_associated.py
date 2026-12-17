"""send-email-for-tenant-rejected-until-each-referenced-resource-is-associated."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-for-tenant-rejected-until-each-referenced-resource-is-associated"
GROUP = "tenants"
SERVICES = ["sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SINK = "success@simulator.amazonses.com"


def _verified_zone_apex(route53, sesv2) -> str:
    """Apex of the public hosted zone carrying _ZONE_TAG whose domain SES reports verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG not in found["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            if sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
                return apex
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag with an SES-verified apex, so the "
        "account has no verified domain to send from"
    )


def _undo(call, gone: str):
    """Cleanup running call(); only the resource's own not-found code counts as done."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise

    return undo


def _refused(call) -> tuple[str, str]:
    """(code, message) the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was expected to be refused, but it returned {answer!r}")


def _arn(ctx, kind: str, name: str) -> str:
    return f"arn:aws:ses:{ctx.region}:{ctx.account}:{kind}/{name}"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SendEmail naming a tenant is refused with AccessDeniedException naming each referenced
    identity or configuration set the tenant is not associated with; each association lets the
    identical send through, and removing the identity's association refuses it again.
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_zone_apex(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-tns-')}@{apex}"
    tenant = ctx.unique_name("sim2real-tenant-")
    config_set = ctx.unique_name("sim2real-tcs-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    identity_arn = _arn(ctx, "identity", apex)
    config_set_arn = _arn(ctx, "configuration-set", config_set)

    sesv2.create_tenant(TenantName=tenant, Tags=tag)
    ctx.on_cleanup(_undo(lambda: sesv2.delete_tenant(TenantName=tenant), "NotFoundException"))
    sesv2.create_configuration_set(ConfigurationSetName=config_set, Tags=tag)
    ctx.on_cleanup(
        _undo(lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set), "NotFoundException")
    )

    content = {
        "Simple": {
            "Subject": {"Data": "tenant scoped send"},
            "Body": {"Text": {"Data": "resource association gate"}},
        }
    }
    to = {"ToAddresses": [_SINK]}

    def send(tenant_name: str | None, config_name: str | None):
        if tenant_name is None:
            return sesv2.send_email(
                FromEmailAddress=sender, Destination=to, Content=content, ConfigurationSetName=config_name
            )
        if config_name is None:
            return sesv2.send_email(
                FromEmailAddress=sender, Destination=to, Content=content, TenantName=tenant_name
            )
        return sesv2.send_email(
            FromEmailAddress=sender,
            Destination=to,
            Content=content,
            TenantName=tenant_name,
            ConfigurationSetName=config_name,
        )

    def associate(arn: str) -> None:
        sesv2.create_tenant_resource_association(TenantName=tenant, ResourceArn=arn)
        ctx.on_cleanup(
            _undo(
                lambda: sesv2.delete_tenant_resource_association(TenantName=tenant, ResourceArn=arn),
                "NotFoundException",
            )
        )

    def denial(arn: str) -> tuple[str, str]:
        return "AccessDeniedException", f"Tenant not associated with resources [{arn}]."

    def accepted(refusal: tuple[str, str], config_name: str | None):
        """Send until the association reaches the sending path; any other answer fails."""
        for attempt in range(8):
            try:
                return send(tenant, config_name)
            except ClientError as exc:
                if (exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")) != refusal:
                    raise
            time.sleep(min(2.0, 0.5 * 2**attempt))
        raise AssertionError(f"the associated send was still refused with {refusal!r}")

    plain = send(None, config_set)
    assert plain.get("MessageId"), f"the send without a tenant was not accepted: {plain!r}"

    got = _refused(lambda: send(tenant, None))
    assert got == denial(identity_arn), f"SendEmail for a tenant without the identity gave {got!r}"
    held = sesv2.list_tenant_resources(TenantName=tenant).get("TenantResources", [])
    assert held == [], f"the tenant holds resources it was never given: {held!r}"

    associate(identity_arn)
    first = accepted(denial(identity_arn), None)
    assert first.get("MessageId"), f"the tenant send with the identity associated returned {first!r}"

    got = _refused(lambda: send(tenant, config_set))
    assert got == denial(config_set_arn), f"SendEmail with an unassociated configuration set gave {got!r}"

    associate(config_set_arn)
    second = accepted(got, config_set)
    assert second.get("MessageId"), f"the send with both resources associated returned {second!r}"
    listed = sorted(r["ResourceArn"] for r in sesv2.list_tenant_resources(TenantName=tenant)["TenantResources"])
    assert listed == sorted([identity_arn, config_set_arn]), f"ListTenantResources reads {listed!r}"

    sesv2.delete_tenant_resource_association(TenantName=tenant, ResourceArn=identity_arn)
    for attempt in range(8):
        try:
            late = send(tenant, config_set)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert late.get("MessageId"), f"a send after the disassociation returned {late!r}"
        # The removed association may take a moment to leave the sending path.
        time.sleep(min(2.0, 0.5 * 2**attempt))
    else:
        raise AssertionError("the send was still accepted after the identity left the tenant")
    assert got == denial(identity_arn), f"SendEmail after the disassociation gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
