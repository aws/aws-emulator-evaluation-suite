"""send-bulk-email-stored-template-attachment-restricted-extension-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-stored-template-attachment-restricted-extension-rejected"
GROUP = "sending"
SERVICES = ["sesv2"]

_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RCPT = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a lower-case UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}")


def _domain_from_baseline(ctx, route53, sesv2):
    """Name of the public zone tagged _TAG; SES must consider it verified for sending."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        public = [z for z in page["HostedZones"] if not z["Config"].get("PrivateZone")]
        for z in public:
            found = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=z["Id"].split("/")[-1]
            )["ResourceTagSet"]["Tags"]
            if _TAG in found:
                apex = z["Name"].rstrip(".")
                sendable = sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
                assert sendable is True, f"{apex!r} is not verified for sending in {ctx.region}"
                return apex
    raise AssertionError(
        "this account holds no public zone tagged as the DNS baseline, "
        "so it has no verified sending domain"
    )


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _send_with(sesv2, sender, template_name, file_name):
    """Results of a two-entry bulk send of the stored template plus one attachment ``file_name``."""
    return sesv2.send_bulk_email(
        FromEmailAddress=sender,
        DefaultContent={
            "Template": {
                "TemplateName": template_name,
                "TemplateData": json.dumps({"item": "none"}),
                "Attachments": [
                    {"RawContent": b"%PDF-1.4\n%sample\n", "FileName": file_name,
                     "ContentType": "application/pdf"}
                ],
            }
        },
        BulkEmailEntries=[
            {
                "Destination": {"ToAddresses": [_RCPT]},
                "ReplacementEmailContent": {
                    "ReplacementTemplate": {"ReplacementTemplateData": json.dumps({"item": i})}
                },
            }
            for i in ("cup", "pen")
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
    """Attachments sent beside a stored template's TemplateName are validated too: a .pdf sends every
    entry, a restricted .scr fails each with INVALID_PARAMETER, and the template is left as stored.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_Template.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/header-fields.html
    """
    route53 = ctx.client("route53")
    sesv2 = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-bulkst-')}@{_domain_from_baseline(ctx, route53, sesv2)}"

    name = ctx.unique_name("sim2real-bulkst-tpl-")
    content = {"Subject": "Receipt for {{item}}", "Text": "item={{item}}"}
    sesv2.create_email_template(
        TemplateName=name, TemplateContent=content, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(lambda n=name: sesv2.delete_email_template(TemplateName=n), "NotFoundException")
    )

    sent = _send_with(sesv2, sender, name, "receipt.pdf")
    assert [r.get("Status") for r in sent] == ["SUCCESS", "SUCCESS"], (
        f"a .pdf beside the stored template must send both entries, got {sent!r}"
    )
    sent_ids = [r.get("MessageId") for r in sent]
    assert len(set(sent_ids)) == 2 and all(isinstance(m, str) and _MESSAGE_ID.fullmatch(m) for m in sent_ids), (
        f"each sent entry needs its own MessageId, got {sent_ids!r}"
    )

    refused = _send_with(sesv2, sender, name, "receipt.scr")
    assert len(refused) == 2, f"expected one result per entry, got {refused!r}"
    for idx, r in enumerate(refused):
        assert (r.get("Status"), r.get("Error")) == ("INVALID_PARAMETER", "Illegal filename 'receipt.scr'."), (
            f"entry {idx}: a restricted .scr attachment must fail the entry, got {r!r}"
        )
        assert r.get("MessageId") is None, f"refused entry {idx} was given a MessageId: {r!r}"

    stored = sesv2.get_email_template(TemplateName=name)
    assert stored["TemplateName"] == name and stored["TemplateContent"] == content, (
        f"a send must not alter the stored template, got {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
