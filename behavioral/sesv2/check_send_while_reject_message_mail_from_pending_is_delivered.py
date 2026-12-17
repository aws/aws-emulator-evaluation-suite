"""send-while-reject-message-mail-from-pending-is-delivered."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-while-reject-message-mail-from-pending-is-delivered"
GROUP = "mail-from"
SERVICES = ["sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a UUID, then a 6-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}-[0-9]{6}")
# Every MailFromDomainStatus but SUCCESS: no MX record has confirmed the domain.
_UNCONFIRMED = {"PENDING", "FAILED", "TEMPORARY_FAILURE"}


def _sending_domain(route53, ses) -> str:
    """Apex of the public zone carrying _ZONE_TAG, checked verified for sending in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            listed = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG not in listed["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            verified = ses.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
            assert verified is True, f"the tagged zone's domain reads VerifiedForSendingStatus={verified!r}"
            return apex
    raise AssertionError("no public hosted zone carries the verified sending domain tag")


def _teardown(undo, *not_found: str):
    """Cleanup running undo(); only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A verified address whose custom MAIL FROM has no MX record yet, set under REJECT_MESSAGE,
    is not refused: SendEmail returns a message id and SendBulkEmail an entry SUCCESS, as under
    USE_DEFAULT_VALUE.
    """
    ses = ctx.client("sesv2")
    domain = _sending_domain(ctx.client("route53"), ses)
    label = ctx.unique_name("sim2real-mfpend-").lower()
    sender = f"{label}@{domain}"
    ses.create_email_identity(EmailIdentity=sender, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: ses.delete_email_identity(EmailIdentity=sender), "NotFoundException")
    )
    sendable = ses.get_email_identity(EmailIdentity=sender)["VerifiedForSendingStatus"]
    assert sendable is True, (
        f"an address under the verified domain reads VerifiedForSendingStatus={sendable!r}"
    )
    # A subdomain nothing publishes an MX record for, so the MAIL FROM check cannot succeed.
    mail_from = f"{label}.{domain}"

    def single() -> None:
        message_id = ses.send_email(
            FromEmailAddress=sender,
            Destination={"ToAddresses": [_RECIPIENT]},
            Content={
                "Simple": {
                    "Subject": {"Data": "envelope"},
                    "Body": {"Text": {"Data": "custom MAIL FROM pending"}},
                }
            },
        )["MessageId"]
        assert isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id), (
            f"SendEmail returned a MessageId of length {len(str(message_id))} not in SES form"
        )

    def bulk() -> list:
        reply = ses.send_bulk_email(
            FromEmailAddress=sender,
            DefaultContent={
                "Template": {
                    "TemplateContent": {"Subject": "envelope", "Text": "Hi {{who}}"},
                    "TemplateData": '{"who": "John Doe"}',
                }
            },
            BulkEmailEntries=[{"Destination": {"ToAddresses": [_RECIPIENT]}}],
        )
        return [entry.get("Status") for entry in reply["BulkEmailEntryResults"]]

    for behaviour in ("REJECT_MESSAGE", "USE_DEFAULT_VALUE"):
        ses.put_email_identity_mail_from_attributes(
            EmailIdentity=sender, MailFromDomain=mail_from, BehaviorOnMxFailure=behaviour
        )
        attrs = ses.get_email_identity(EmailIdentity=sender)["MailFromAttributes"]
        settled = {k: v for k, v in attrs.items() if k != "MailFromDomainStatus"}
        expected = {"MailFromDomain": mail_from, "BehaviorOnMxFailure": behaviour}
        assert settled == expected, f"under {behaviour} GetEmailIdentity reports {attrs!r}"
        status = attrs.get("MailFromDomainStatus")
        assert status in _UNCONFIRMED, (
            f"a MAIL FROM domain with no MX record reads MailFromDomainStatus {status!r}"
        )
        single()
        statuses = bulk()
        assert statuses == ["SUCCESS"], f"SendBulkEmail under {behaviour} gave {statuses!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
