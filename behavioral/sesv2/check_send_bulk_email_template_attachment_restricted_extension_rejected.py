"""send-bulk-email-template-attachment-restricted-extension-rejected."""
from __future__ import annotations

import json
import re

from behavioral_harness import tags

CHECK = "send-bulk-email-template-attachment-restricted-extension-rejected"
GROUP = "sending"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SINK = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a lower-case UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}")


def _sending_domain(ctx, route53, sesv2):
    """Apex of the public hosted zone carrying _ZONE_MARK; SES must report it verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            marks = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_MARK not in marks["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            status = sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
            assert status is True, f"domain {apex!r} is not verified for sending in {ctx.region}"
            return apex
    raise AssertionError(
        "no public hosted zone is tagged as the DNS baseline, "
        "so there is no verified sender domain"
    )


def _bulk(sesv2, sender, file_name):
    """One SendBulkEmail of two entries whose default template carries one attachment ``file_name``."""
    return sesv2.send_bulk_email(
        FromEmailAddress=sender,
        DefaultContent={
            "Template": {
                "TemplateContent": {"Subject": "Report for {{team}}", "Text": "team={{team}}"},
                "TemplateData": json.dumps({"team": "unset"}),
                "Attachments": [
                    {
                        "RawContent": b"weekly report, plain text\n",
                        "FileName": file_name,
                        "ContentType": "text/plain",
                        "ContentDisposition": "ATTACHMENT",
                    }
                ],
            }
        },
        BulkEmailEntries=[
            {
                "Destination": {"ToAddresses": [_SINK]},
                "ReplacementEmailContent": {
                    "ReplacementTemplate": {"ReplacementTemplateData": json.dumps({"team": t})}
                },
            }
            for t in ("red", "blue")
        ],
    )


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
    """SendBulkEmail reads the Attachments under DefaultContent.Template: a .txt attachment sends every
    entry, and the same request naming a restricted .exe file refuses every entry and sends none.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_Template.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/header-fields.html
    """
    route53 = ctx.client("route53")
    sesv2 = ctx.client("sesv2")
    domain = _sending_domain(ctx, route53, sesv2)
    sender = f"{ctx.unique_name('sim2real-bulkatt-')}@{domain}"

    accepted = _bulk(sesv2, sender, "report.txt")["BulkEmailEntryResults"]
    assert [r.get("Status") for r in accepted] == ["SUCCESS", "SUCCESS"], (
        f"a .txt attachment must let both entries send, got {accepted!r}"
    )
    ids = [r.get("MessageId") for r in accepted]
    assert all(isinstance(i, str) and _MESSAGE_ID.fullmatch(i) for i in ids) and len(set(ids)) == 2, (
        f"each accepted entry must carry its own MessageId, got {ids!r}"
    )

    refused = _bulk(sesv2, sender, "report.exe")["BulkEmailEntryResults"]
    assert len(refused) == 2, f"expected one result per entry, got {refused!r}"
    for idx, entry in enumerate(refused):
        verdict = (entry.get("Status"), entry.get("Error"))
        assert verdict == ("INVALID_PARAMETER", "Illegal filename 'report.exe'."), (
            f"entry {idx} with a restricted .exe attachment must be refused, got {entry!r}"
        )
        assert "MessageId" not in entry, f"refused entry {idx} must not be sent, got {entry!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
