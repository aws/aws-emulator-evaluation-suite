"""send-bulk-email-template-attachment-malformed-content-type-rejected."""
from __future__ import annotations

import json
import re

from behavioral_harness import tags

CHECK = "send-bulk-email-template-attachment-malformed-content-type-rejected"
GROUP = "sending"
SERVICES = ["sesv2"]

_BASELINE = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SIMULATOR = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a lower-case UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}")


def _verified_apex(ctx, route53, sesv2):
    """The verified domain at the apex of the public zone tagged _BASELINE."""
    paginator = route53.get_paginator("list_hosted_zones")
    for zone in (z for page in paginator.paginate() for z in page["HostedZones"]):
        if zone["Config"].get("PrivateZone"):
            continue
        tag_set = route53.list_tags_for_resource(
            ResourceType="hostedzone", ResourceId=zone["Id"].split("/")[-1]
        )["ResourceTagSet"]["Tags"]
        if _BASELINE in tag_set:
            name = zone["Name"].rstrip(".")
            verified = sesv2.get_email_identity(EmailIdentity=name)["VerifiedForSendingStatus"]
            assert verified is True, f"{name!r} is not verified for sending in {ctx.region}"
            return name
    raise AssertionError(
        "the account has no public zone tagged as its DNS baseline, "
        "so no sender domain is verified"
    )


def _send(sesv2, sender, content_type):
    """BulkEmailEntryResults of a two-entry send whose template attaches a file of ``content_type``."""
    attachment = {
        "RawContent": b"col_a,col_b\n1,2\n",
        "FileName": "table.csv",
        "ContentType": content_type,
    }
    template = {
        "TemplateContent": {"Subject": "Table {{n}}", "Text": "n={{n}}"},
        "TemplateData": json.dumps({"n": "0"}),
        "Attachments": [attachment],
    }
    entries = [
        {
            "Destination": {"ToAddresses": [_SIMULATOR]},
            "ReplacementEmailContent": {
                "ReplacementTemplate": {"ReplacementTemplateData": json.dumps({"n": n})}
            },
        }
        for n in ("1", "2")
    ]
    resp = sesv2.send_bulk_email(
        FromEmailAddress=sender, DefaultContent={"Template": template}, BulkEmailEntries=entries
    )
    return resp["BulkEmailEntryResults"]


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
    """A bulk template attachment whose ContentType lacks the type/subtype slash fails every entry with
    INVALID_PARAMETER and no message, while text/csv sends each entry.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_Attachment.html
    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_BulkEmailEntryResult.html
    """
    route53 = ctx.client("route53")
    sesv2 = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-bulkct-')}@{_verified_apex(ctx, route53, sesv2)}"

    good = _send(sesv2, sender, "text/csv")
    assert [e.get("Status") for e in good] == ["SUCCESS", "SUCCESS"], (
        f"a text/csv attachment must send both entries, got {good!r}"
    )
    sent_ids = {e.get("MessageId") for e in good}
    assert len(sent_ids) == 2 and all(isinstance(i, str) and _MESSAGE_ID.fullmatch(i) for i in sent_ids), (
        f"each sent entry needs a distinct MessageId, got {good!r}"
    )

    bad = _send(sesv2, sender, "textcsv")
    assert len(bad) == 2, f"one result per entry expected, got {bad!r}"
    expected = ("INVALID_PARAMETER", "In Content-Type string <textcsv>, expected '/', got null")
    for idx, entry in enumerate(bad):
        assert (entry.get("Status"), entry.get("Error")) == expected, (
            f"entry {idx}: a slashless ContentType must fail the entry as {expected!r}, got {entry!r}"
        )
        assert entry.get("MessageId") is None, f"failed entry {idx} carries a MessageId: {entry!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
