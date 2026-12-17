"""custom-verification-template-update-to-unverified-display-name-address-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-verification-template-update-to-unverified-display-name-address-rejected"
GROUP = "identity"
SERVICES = ["sesv2"]

_BASELINE_MARKER = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _sending_domain(route53, ses) -> str:
    """The SES-verified apex of a public hosted zone that carries the baseline marker tag."""
    apexes = []
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            labels = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_MARKER in labels["ResourceTagSet"]["Tags"]:
                apexes.append(zone["Name"].rstrip("."))
    for apex in sorted(apexes):
        if ses.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
            return apex
    raise AssertionError(
        f"none of the {len(apexes)} baseline-tagged public zones is verified for sending in SES"
    )


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_template(ses, name: str):
    def undo() -> None:
        try:
            ses.delete_custom_verification_email_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A custom verification template keeps a display-name From verbatim when its address is
    verified, and an update to a display-name From around an unverified address is refused with
    NotFoundException and leaves the stored From unchanged.
    """
    ses = ctx.client("sesv2")
    domain = _sending_domain(ctx.client("route53"), ses)
    name = ctx.unique_name("sim2real-cvt-")
    mailbox = f"{ctx.unique_name('sim2real-cv-')}@{domain}"
    friendly = f'"Welcome Desk" <{mailbox}>'
    body = {
        "TemplateSubject": "Confirm your address",
        "TemplateContent": "<html><body><p>Select the link below to confirm.</p></body></html>",
        "SuccessRedirectionURL": "https://example.com/confirmed",
        "FailureRedirectionURL": "https://example.com/not-confirmed",
    }

    ses.create_custom_verification_email_template(
        TemplateName=name, FromEmailAddress=friendly, Tags=_TAGS, **body
    )
    ctx.on_cleanup(_drop_template(ses, name))

    stored = ses.get_custom_verification_email_template(TemplateName=name)
    assert stored["FromEmailAddress"] == friendly, (
        f"the display-name From must be stored as sent, {friendly!r}; read back "
        f"{stored['FromEmailAddress']!r}"
    )
    assert stored["TemplateSubject"] == body["TemplateSubject"], (
        f"stored subject is {stored['TemplateSubject']!r}"
    )

    outsider = f"Welcome Desk <{ctx.unique_name('sim2real-cv-')}@example.com>"
    got = _refusal(
        lambda: ses.update_custom_verification_email_template(
            TemplateName=name, FromEmailAddress=outsider, **body
        )
    )
    assert got == ("NotFoundException", f"The from email address <{outsider}> is not verified"), (
        f"an update to a display-name From around an unverified address answered {got!r}"
    )

    after = ses.get_custom_verification_email_template(TemplateName=name)
    assert after["FromEmailAddress"] == friendly, (
        f"the refused update must leave the From as {friendly!r}; it reads "
        f"{after['FromEmailAddress']!r}"
    )

    # The legal neighbour: the same update with the bare verified address is accepted.
    ses.update_custom_verification_email_template(
        TemplateName=name, FromEmailAddress=mailbox, **body
    )
    final = ses.get_custom_verification_email_template(TemplateName=name)
    assert final["FromEmailAddress"] == mailbox, (
        f"an update to the bare verified address must be stored; read back "
        f"{final['FromEmailAddress']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
