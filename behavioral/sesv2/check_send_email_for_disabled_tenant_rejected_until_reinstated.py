"""send-email-for-disabled-tenant-rejected-until-reinstated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-for-disabled-tenant-rejected-until-reinstated"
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


def _answer(call) -> tuple[str, str] | dict:
    """The send's response, or the (code, message) it was refused with."""
    try:
        return call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _until(read, done, what: str):
    """Read until done(value) holds; raise naming the last value when it never does."""
    value = None
    for attempt in range(10):
        value = read()
        if done(value):
            return value
        time.sleep(min(2.0, 0.5 * 2**attempt))
    raise AssertionError(f"{what} never held; last read {value!r}")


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
    """A tenant whose customer-managed status is DISABLED has its SendEmail refused while the
    same send without TenantName still succeeds; REINSTATED lets the identical tenant send through.
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_zone_apex(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-tds-')}@{apex}"
    tenant = ctx.unique_name("sim2real-tenant-")
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{apex}"

    tenant_arn = sesv2.create_tenant(TenantName=tenant, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "TenantArn"
    ]
    ctx.on_cleanup(_undo(lambda: sesv2.delete_tenant(TenantName=tenant), "NotFoundException"))
    arn_form = rf"arn:aws:ses:{re.escape(ctx.region)}:{ctx.account}:tenant/{re.escape(tenant)}/tn-[0-9a-z]+"
    assert re.fullmatch(arn_form, tenant_arn), f"CreateTenant returned a TenantArn shaped {tenant_arn!r}"
    sesv2.create_tenant_resource_association(TenantName=tenant, ResourceArn=identity_arn)
    ctx.on_cleanup(
        _undo(
            lambda: sesv2.delete_tenant_resource_association(TenantName=tenant, ResourceArn=identity_arn),
            "NotFoundException",
        )
    )

    content = {
        "Simple": {
            "Subject": {"Data": "tenant sending status"},
            "Body": {"Text": {"Data": "customer managed status gate"}},
        }
    }
    to = {"ToAddresses": [_SINK]}

    def tenant_send():
        return sesv2.send_email(FromEmailAddress=sender, Destination=to, Content=content, TenantName=tenant)

    def plain_send():
        return sesv2.send_email(FromEmailAddress=sender, Destination=to, Content=content)

    def entity():
        return sesv2.get_reputation_entity(
            ReputationEntityType="RESOURCE", ReputationEntityReference=tenant_arn
        )["ReputationEntity"]

    def sent(value) -> bool:
        return isinstance(value, dict) and bool(value.get("MessageId"))

    first = _until(lambda: _answer(tenant_send), sent, "a send for the enabled tenant succeeding")
    assert sent(first), f"the enabled tenant's send returned {first!r}"

    def set_status(status: str) -> None:
        sesv2.update_reputation_entity_customer_managed_status(
            ReputationEntityType="RESOURCE", ReputationEntityReference=tenant_arn, SendingStatus=status
        )

    set_status("DISABLED")
    disabled = _until(entity, lambda e: e.get("SendingStatusAggregate") == "DISABLED", "DISABLED")
    assert disabled["CustomerManagedStatus"]["Status"] == "DISABLED", (
        f"the customer-managed status reads {disabled['CustomerManagedStatus']!r}"
    )

    refused = _until(lambda: _answer(tenant_send), lambda v: not sent(v), "the disabled tenant refused")
    advice = "For more information, please check the resource configuration and status."
    paused = ("MessageRejected", f"Sending disabled for <{tenant_arn}>. {advice}")
    assert refused == paused, f"SendEmail for the disabled tenant gave {refused!r}"

    untenanted = plain_send()
    assert sent(untenanted), f"the send without a tenant was refused too: {untenanted!r}"

    set_status("REINSTATED")
    back = _until(entity, lambda e: e.get("SendingStatusAggregate") == "REINSTATED", "REINSTATED")
    assert back["CustomerManagedStatus"]["Status"] == "REINSTATED", (
        f"the customer-managed status reads {back['CustomerManagedStatus']!r}"
    )
    again = _until(lambda: _answer(tenant_send), sent, "the reinstated tenant's send succeeding")
    assert again["MessageId"] != first["MessageId"], (
        f"the reinstated send reused the first message id {again['MessageId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
