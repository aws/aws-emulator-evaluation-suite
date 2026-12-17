"""send-bulk-email-for-tenant-rejected-until-its-stored-template-is-associated."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-for-tenant-rejected-until-its-stored-template-is-associated"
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


def _answer(call):
    """The response, or the (code, message) the call was refused with."""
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
    """SendBulkEmail naming a tenant and a stored template the tenant is not associated with is
    refused, naming the template, while the same request without TenantName delivers its entry;
    once the template is associated, the identical tenant request delivers too.
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_zone_apex(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-tbk-')}@{apex}"
    tenant = ctx.unique_name("sim2real-tenant-")
    template = ctx.unique_name("sim2real-tbt-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{apex}"
    template_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:template/{template}"

    sesv2.create_tenant(TenantName=tenant, Tags=tag)
    ctx.on_cleanup(_undo(lambda: sesv2.delete_tenant(TenantName=tenant), "NotFoundException"))
    sesv2.create_email_template(
        TemplateName=template,
        TemplateContent={"Subject": "batch for {{who}}", "Text": "hello {{who}}"},
        Tags=tag,
    )
    ctx.on_cleanup(_undo(lambda: sesv2.delete_email_template(TemplateName=template), "NotFoundException"))

    def associate(arn: str) -> None:
        sesv2.create_tenant_resource_association(TenantName=tenant, ResourceArn=arn)
        ctx.on_cleanup(
            _undo(
                lambda: sesv2.delete_tenant_resource_association(TenantName=tenant, ResourceArn=arn),
                "NotFoundException",
            )
        )

    associate(identity_arn)
    stored = {"Template": {"TemplateName": template, "TemplateData": '{"who": "Jane Doe"}'}}
    entries = [{"Destination": {"ToAddresses": [_SINK]}}]

    def bulk_for_tenant():
        return sesv2.send_bulk_email(
            FromEmailAddress=sender, DefaultContent=stored, BulkEmailEntries=entries, TenantName=tenant
        )

    def outcome(response) -> list:
        return [(r.get("Status"), bool(r.get("MessageId"))) for r in response["BulkEmailEntryResults"]]

    plain = sesv2.send_bulk_email(FromEmailAddress=sender, DefaultContent=stored, BulkEmailEntries=entries)
    assert outcome(plain) == [("SUCCESS", True)], f"the request without a tenant read {outcome(plain)!r}"

    denied = ("AccessDeniedException", f"Tenant not associated with resources [{template_arn}].")
    # The identity's association may still be reaching the sending path, which names it too.
    got = _until(lambda: _answer(bulk_for_tenant), lambda v: v == denied or not isinstance(v, tuple), "a refusal")
    assert got == denied, f"SendBulkEmail with the unassociated template gave {got!r}"

    associate(template_arn)
    listed = sorted(r["ResourceArn"] for r in sesv2.list_tenant_resources(TenantName=tenant)["TenantResources"])
    assert listed == sorted([identity_arn, template_arn]), f"ListTenantResources reads {listed!r}"

    delivered = _until(lambda: _answer(bulk_for_tenant), lambda v: not isinstance(v, tuple), "acceptance")
    assert outcome(delivered) == [("SUCCESS", True)], f"the tenant request read {outcome(delivered)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
