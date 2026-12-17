"""send-bulk-email-template-attachment-extension-match-ignores-case-rejected."""
from __future__ import annotations

import json
import re

from behavioral_harness import tags

CHECK = "send-bulk-email-template-attachment-extension-match-ignores-case-rejected"
GROUP = "sending"
SERVICES = ["sesv2"]

_DNS_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_TO = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a lower-case UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}")


def _baseline_sender_domain(ctx, route53, sesv2):
    """Domain of the tagged public baseline zone, which SES must already have verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for hz in page["HostedZones"]:
            if hz["Config"].get("PrivateZone"):
                continue
            hz_tags = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=hz["Id"].split("/")[-1]
            )["ResourceTagSet"]["Tags"]
            if _DNS_BASELINE_TAG not in hz_tags:
                continue
            domain = hz["Name"].rstrip(".")
            ok = sesv2.get_email_identity(EmailIdentity=domain)["VerifiedForSendingStatus"]
            assert ok is True, f"baseline domain {domain!r} is not verified in {ctx.region}"
            return domain
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag; "
        "nothing to send from"
    )


def _entry_results(sesv2, sender, file_name):
    """Per-entry results of a two-entry bulk send attaching one file named ``file_name``."""
    return sesv2.send_bulk_email(
        FromEmailAddress=sender,
        DefaultContent={
            "Template": {
                "TemplateContent": {"Subject": "Notes {{who}}", "Text": "who={{who}}"},
                "TemplateData": json.dumps({"who": "all"}),
                "Attachments": [{"RawContent": b"meeting notes\n", "FileName": file_name}],
            }
        },
        BulkEmailEntries=[
            {
                "Destination": {"ToAddresses": [_TO]},
                "ReplacementEmailContent": {
                    "ReplacementTemplate": {"ReplacementTemplateData": json.dumps({"who": w})}
                },
            }
            for w in ("ana", "bo")
        ],
    )["BulkEmailEntryResults"]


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
    """The restricted-extension rule reads only the final extension and ignores its case: a bulk
    template attachment NOTES.BAT fails every entry, while notes.bat.txt sends each one.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/header-fields.html
    """
    route53 = ctx.client("route53")
    sesv2 = ctx.client("sesv2")
    domain = _baseline_sender_domain(ctx, route53, sesv2)
    sender = f"{ctx.unique_name('sim2real-bulkext-')}@{domain}"

    inner = _entry_results(sesv2, sender, "notes.bat.txt")
    assert [r.get("Status") for r in inner] == ["SUCCESS", "SUCCESS"], (
        f"a restricted extension that is not the last one must not block sending, got {inner!r}"
    )
    inner_ids = [r.get("MessageId") for r in inner]
    assert len(set(inner_ids)) == 2 and all(isinstance(i, str) and _MESSAGE_ID.fullmatch(i) for i in inner_ids), (
        f"both sent entries need their own MessageId, got {inner_ids!r}"
    )

    upper = _entry_results(sesv2, sender, "NOTES.BAT")
    assert len(upper) == 2, f"expected one result per entry, got {upper!r}"
    for idx, r in enumerate(upper):
        got = (r.get("Status"), r.get("Error"))
        assert got == ("INVALID_PARAMETER", "Illegal filename 'NOTES.BAT'."), (
            f"entry {idx}: an upper-case restricted extension must still be refused, got {r!r}"
        )
        assert r.get("MessageId") is None, f"refused entry {idx} was given a MessageId: {r!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
