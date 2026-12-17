"""send-email-blocked-attachment-name-rejected-ahead-of-a-missing-template."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-blocked-attachment-name-rejected-ahead-of-a-missing-template"
GROUP = "sending"
SERVICES = ["sesv2"]

_DNS_BASELINE = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_TO = {"ToAddresses": ["success@simulator.amazonses.com"]}
_SES_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}-\d{6}")


def _domain_for_sending(route53, ses) -> str:
    """The verified apex of a public zone tagged as the account's DNS baseline."""
    names = []
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for hosted in page["HostedZones"]:
            if hosted["Config"].get("PrivateZone"):
                continue
            tagging = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=hosted["Id"].rsplit("/", 1)[-1]
            )
            if _DNS_BASELINE in tagging["ResourceTagSet"]["Tags"]:
                names.append(hosted["Name"].rstrip("."))
    for apex in sorted(names):
        if ses.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
            return apex
    raise AssertionError(f"SES verifies none of the {len(names)} DNS-baseline public zones")


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call raises."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it answered {reply!r}")


@tags(
    "axis:precedence",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SendEmail screens attachment file names before it resolves the stored template: a .bat
    attachment on a send naming a missing template is refused with BadRequestException, and the
    missing template's NotFoundException loses.
    """
    ses = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-prec-')}@{_domain_for_sending(ctx.client('route53'), ses)}"
    stored = ctx.unique_name("sim2real-prec-tpl-")
    missing = ctx.unique_name("sim2real-prec-none-")
    ses.create_email_template(
        TemplateName=stored, TemplateContent={"Subject": "Report {{n}}", "Text": "Report {{n}}."}
    )

    def _drop() -> None:
        try:
            ses.delete_email_template(TemplateName=stored)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_drop)

    def send(template: str, file_name: str):
        return ses.send_email(
            FromEmailAddress=sender,
            Destination=_TO,
            Content={
                "Template": {
                    "TemplateName": template,
                    "TemplateData": json.dumps({"n": "7"}),
                    "Attachments": [{"RawContent": b"report body\n", "FileName": file_name}],
                }
            },
        )["MessageId"]

    control = send(stored, "report.txt")
    assert _SES_MESSAGE_ID.fullmatch(control), f"control send MessageId is {control!r}"

    only_template = _refused(lambda: send(missing, "report.txt"))
    assert only_template == ("NotFoundException", f"Template {missing} does not exist."), (
        f"a send naming a missing template answered {only_template!r}"
    )
    only_name = _refused(lambda: send(stored, "report.bat"))
    assert only_name == ("BadRequestException", "Illegal filename 'report.bat'."), (
        f"a send with a .bat attachment answered {only_name!r}"
    )

    both = _refused(lambda: send(missing, "report.bat"))
    assert both == ("BadRequestException", "Illegal filename 'report.bat'."), (
        f"with a missing template and a .bat attachment the file-name refusal must win; got {both!r}"
    )

    restored = send(stored, "report.txt")
    assert _SES_MESSAGE_ID.fullmatch(restored) and restored != control, (
        f"the repaired send must be accepted with a fresh MessageId; control {control!r}, "
        f"repaired {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
