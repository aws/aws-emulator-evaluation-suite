"""pending-address-identity-reject-mail-from-does-not-gate-send-under-verified-domain."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-address-identity-reject-mail-from-does-not-gate-send-under-verified-domain"
GROUP = "mail-from"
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


def _drop_identity(sesv2, identity: str):
    def undo() -> None:
        try:
            sesv2.delete_email_identity(EmailIdentity=identity)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """An address identity sendable through its verified domain keeps a REJECT_MESSAGE MAIL FROM
    whose setup reads PENDING or FAILED, yet SendEmail and SendBulkEmail from that address succeed,
    and the domain identity's own MAIL FROM settings stay as they were.
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_zone_apex(ctx.client("route53"), sesv2)
    domain_mail_from = sesv2.get_email_identity(EmailIdentity=apex)["MailFromAttributes"]
    label = ctx.unique_name("sim2real-mfx-")
    sender = f"{label}@{apex}"
    # A label no record exists for, so the MX lookup SES makes for it cannot succeed.
    envelope = f"{label}.{apex}"

    sesv2.create_email_identity(EmailIdentity=sender, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop_identity(sesv2, sender))
    sesv2.put_email_identity_mail_from_attributes(
        EmailIdentity=sender, MailFromDomain=envelope, BehaviorOnMxFailure="REJECT_MESSAGE"
    )

    own = sesv2.get_email_identity(EmailIdentity=sender)
    state = (own["IdentityType"], own["VerifiedForSendingStatus"])
    assert state == ("EMAIL_ADDRESS", True), (
        f"the address identity should be EMAIL_ADDRESS and sendable through its domain; it reads "
        f"{state!r}"
    )
    attrs = own["MailFromAttributes"]
    assert (attrs["MailFromDomain"], attrs["BehaviorOnMxFailure"]) == (envelope, "REJECT_MESSAGE"), (
        f"GetEmailIdentity reports MAIL FROM {attrs!r} after REJECT_MESSAGE was set"
    )
    # SES moves a MAIL FROM it cannot find an MX record for from PENDING to FAILED on its own clock.
    assert attrs["MailFromDomainStatus"] in ("PENDING", "FAILED"), (
        f"a MAIL FROM domain with no MX record should read PENDING or FAILED; it reads "
        f"{attrs['MailFromDomainStatus']!r}"
    )

    single = sesv2.send_email(
        FromEmailAddress=sender,
        Destination={"ToAddresses": [_SINK]},
        Content={
            "Simple": {
                "Subject": {"Data": "envelope sender resolution"},
                "Body": {"Text": {"Data": "address identity with a pending MAIL FROM"}},
            }
        },
    )
    assert single.get("MessageId"), f"SendEmail from the address returned {single!r}"

    bulk = sesv2.send_bulk_email(
        FromEmailAddress=sender,
        DefaultContent={
            "Template": {
                "TemplateContent": {"Subject": "envelope {{part}}", "Text": "bulk {{part}}"},
                "TemplateData": '{"part": "resolution"}',
            }
        },
        BulkEmailEntries=[{"Destination": {"ToAddresses": [_SINK]}}],
    )
    statuses = [(r.get("Status"), bool(r.get("MessageId"))) for r in bulk["BulkEmailEntryResults"]]
    assert statuses == [("SUCCESS", True)], f"SendBulkEmail entry results read {statuses!r}"

    after = sesv2.get_email_identity(EmailIdentity=apex)["MailFromAttributes"]
    assert after == domain_mail_from, (
        f"the domain identity's MAIL FROM changed from {domain_mail_from!r} to {after!r}"
    )
    assert after.get("MailFromDomain") != envelope, (
        f"the address identity's MAIL FROM leaked onto the domain identity: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
