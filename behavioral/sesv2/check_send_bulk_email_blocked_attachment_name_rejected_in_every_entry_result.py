"""send-bulk-email-blocked-attachment-name-rejected-in-every-entry-result."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-blocked-attachment-name-rejected-in-every-entry-result"
GROUP = "sending"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}")
_ENTRIES = 2


def _from_domain(route53, ses) -> str:
    """A baseline-marked public zone apex that SES reports verified for sending."""
    found = []
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for hz in page["HostedZones"]:
            if hz["Config"].get("PrivateZone"):
                continue
            tagset = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=hz["Id"].rsplit("/", 1)[-1]
            )["ResourceTagSet"]["Tags"]
            if _ZONE_MARK in tagset:
                found.append(hz["Name"].rstrip("."))
    for apex in sorted(found):
        if ses.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
            return apex
    raise AssertionError(f"no verified domain among {len(found)} baseline-marked public zones")


def _bulk_send(ses, sender: str, template: str, file_name: str) -> list:
    attachment = {
        "RawContent": b"line one\nline two\n",
        "FileName": file_name,
        "ContentDisposition": "ATTACHMENT",
        "ContentDescription": "batch notes",
        "ContentTransferEncoding": "BASE64",
    }
    entries = [
        {
            "Destination": {"ToAddresses": ["success@simulator.amazonses.com"]},
            "ReplacementEmailContent": {
                "ReplacementTemplate": {"ReplacementTemplateData": json.dumps({"slot": "0"})}
            },
        },
        {
            "Destination": {"ToAddresses": ["ooto@simulator.amazonses.com"]},
            "ReplacementEmailContent": {
                "ReplacementTemplate": {"ReplacementTemplateData": json.dumps({"slot": "1"})}
            },
        },
    ]
    answer = ses.send_bulk_email(
        FromEmailAddress=sender,
        DefaultContent={
            "Template": {
                "TemplateName": template,
                "TemplateData": json.dumps({"slot": "default"}),
                "Attachments": [attachment],
            }
        },
        BulkEmailEntries=entries,
    )
    return answer["BulkEmailEntryResults"]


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
    """SendBulkEmail screens a blocked attachment file name per entry: the call answers 200 with
    every result INVALID_PARAMETER and no MessageId, while the same batch with a .txt name sends
    each entry.
    """
    ses = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-bulk-')}@{_from_domain(ctx.client('route53'), ses)}"
    template = ctx.unique_name("sim2real-bulk-tpl-")
    ses.create_email_template(
        TemplateName=template,
        TemplateContent={"Subject": "Batch item {{slot}}", "Text": "Item {{slot}} attached."},
    )

    def _drop() -> None:
        try:
            ses.delete_email_template(TemplateName=template)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_drop)

    sent = _bulk_send(ses, sender, template, "notes.txt")
    assert [r["Status"] for r in sent] == ["SUCCESS"] * _ENTRIES, (
        f"a batch with a .txt attachment must send every entry; results were {sent!r}"
    )
    ids = [r.get("MessageId") or "" for r in sent]
    assert all(_MESSAGE_ID.fullmatch(i) for i in ids) and len(set(ids)) == len(ids), (
        f"each sent entry needs its own SES message id; got {ids!r}"
    )

    blocked = "notes.bat"
    refused = _bulk_send(ses, sender, template, blocked)
    assert len(refused) == _ENTRIES, (
        f"one result per entry expected ({_ENTRIES}); got {len(refused)}: {refused!r}"
    )
    for slot, result in enumerate(refused):
        got = (result["Status"], result.get("Error"))
        assert got == ("INVALID_PARAMETER", f"Illegal filename '{blocked}'."), (
            f"entry {slot} with a {blocked!r} attachment answered {got!r}"
        )
        assert not result.get("MessageId"), (
            f"a refused entry must carry no message id; entry {slot} has {result.get('MessageId')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
