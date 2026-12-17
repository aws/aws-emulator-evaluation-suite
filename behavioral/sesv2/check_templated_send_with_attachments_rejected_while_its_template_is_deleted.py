"""templated-send-with-attachments-rejected-while-its-template-is-deleted."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "templated-send-with-attachments-rejected-while-its-template-is-deleted"
GROUP = "sending"
SERVICES = ["sesv2"]

_BASELINE = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SIMULATOR = "success@simulator.amazonses.com"
_ID_SHAPE = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}-[0-9]{6}")
_TEMPLATE_BODY = {"Subject": "Invoice {{ref}}", "Text": "Invoice {{ref}} and its notes are attached."}


def _verified_apex(route53, ses) -> str:
    """Apex of a baseline-tagged public hosted zone whose SES identity can send."""
    zones = []
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for item in page["HostedZones"]:
            if item["Config"].get("PrivateZone"):
                continue
            marks = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=item["Id"].rsplit("/", 1)[-1]
            )["ResourceTagSet"]["Tags"]
            if _BASELINE in marks:
                zones.append(item["Name"].rstrip("."))
    for apex in sorted(zones):
        if ses.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
            return apex
    raise AssertionError(f"{len(zones)} baseline-tagged public zone(s), none verified for sending")


def _code_and_message(call) -> tuple[str, str]:
    """(code, message) the call is refused with; raises if it succeeds."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {out!r}")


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
    """A templated SendEmail carrying attachments sends while its stored template exists, is
    refused with NotFoundException once the template is deleted, and the identical send works
    again after the template is recreated under the same name.
    """
    ses = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-tpl-')}@{_verified_apex(ctx.client('route53'), ses)}"
    template = ctx.unique_name("sim2real-att-tpl-")

    ses.create_email_template(TemplateName=template, TemplateContent=_TEMPLATE_BODY)

    def _drop() -> None:
        try:
            ses.delete_email_template(TemplateName=template)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_drop)

    attachments = [
        {
            "RawContent": b"invoice total: 42\n",
            "ContentDisposition": "ATTACHMENT",
            "FileName": "invoice.txt",
            "ContentDescription": "invoice summary",
            "ContentTransferEncoding": "BASE64",
        },
        {
            "RawContent": b"item,qty\nwidget,2\n",
            "ContentDisposition": "INLINE",
            "FileName": "items.csv",
            "ContentDescription": "line items",
            "ContentTransferEncoding": "QUOTED_PRINTABLE",
            "ContentType": "text/csv",
            "ContentId": "items",
        },
    ]

    def send():
        return ses.send_email(
            FromEmailAddress=sender,
            Destination={"ToAddresses": [_SIMULATOR]},
            Content={
                "Template": {
                    "TemplateName": template,
                    "TemplateData": json.dumps({"ref": "A-1001"}),
                    "Attachments": attachments,
                }
            },
        )["MessageId"]

    first = send()
    assert _ID_SHAPE.fullmatch(first), f"the first send's MessageId has an unexpected form: {first!r}"

    ses.delete_email_template(TemplateName=template)
    gone = _code_and_message(lambda: ses.get_email_template(TemplateName=template))
    assert gone == ("NotFoundException", f"Template {template} does not exist."), (
        f"reading the deleted template answered {gone!r}"
    )

    got = _code_and_message(send)
    assert got == ("NotFoundException", f"Template {template} does not exist."), (
        f"a templated send naming the deleted template answered {got!r}"
    )

    ses.create_email_template(TemplateName=template, TemplateContent=_TEMPLATE_BODY)
    again = send()
    assert _ID_SHAPE.fullmatch(again) and again != first, (
        f"the send after recreating the template must get a new MessageId; first {first!r}, "
        f"now {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
