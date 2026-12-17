"""update-custom-verification-template-omitting-attributes-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-custom-verification-template-omitting-attributes-rejected"
GROUP = "custom-verification"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_KEPT = ("FromEmailAddress", "TemplateSubject", "TemplateContent",
         "SuccessRedirectionURL", "FailureRedirectionURL")


def _verified_apex(route53, sesv2) -> str:
    """Apex of the public zone carrying _ZONE_MARK, which SES reports verified for sending."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            marks = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone["Id"].rsplit("/", 1)[-1]
            )["ResourceTagSet"]["Tags"]
            if _ZONE_MARK not in marks:
                continue
            apex = zone["Name"].rstrip(".")
            state = sesv2.get_email_identity(EmailIdentity=apex)
            assert state["VerifiedForSendingStatus"] is True, (
                f"the tagged zone apex is not verified for sending: {state['VerifiedForSendingStatus']!r}"
            )
            return apex
    raise AssertionError("no public hosted zone carries the DNS baseline mark; nothing to send from")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused ``call``; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _snapshot(sesv2, name: str) -> dict:
    got = sesv2.get_custom_verification_email_template(TemplateName=name)
    return {k: got[k] for k in _KEPT}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """UpdateCustomVerificationEmailTemplate that leaves out FromEmailAddress is refused with
    BadRequestException and changes nothing; the same update with all six attributes succeeds.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html
    """
    sesv2 = ctx.client("sesv2")
    # The request must reach the service without its modelled required members.
    loose = ctx.client("sesv2", config=Config(parameter_validation=False))
    apex = _verified_apex(ctx.client("route53"), sesv2)

    name = ctx.unique_name("sim2real-cvt-upd-")
    original = {
        "FromEmailAddress": f"{ctx.unique_name('sim2real-cvt-from-').lower()}@{apex}",
        "TemplateSubject": "Confirm your address",
        "TemplateContent": "<html><body><p>Follow the link to confirm.</p></body></html>",
        "SuccessRedirectionURL": "https://example.com/welcome",
        "FailureRedirectionURL": "https://example.com/retry",
    }
    sesv2.create_custom_verification_email_template(
        TemplateName=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **original
    )

    def _undo() -> None:
        try:
            sesv2.delete_custom_verification_email_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_undo)
    assert _snapshot(sesv2, name) == original, "the created template did not read back as sent"

    new_subject = "Confirm your address now"
    full = dict(original, TemplateSubject=new_subject)
    partial = {k: v for k, v in full.items() if k != "FromEmailAddress"}
    got = _refusal(
        lambda: loose.update_custom_verification_email_template(TemplateName=name, **partial)
    )
    want = (
        "BadRequestException",
        "1 validation error detected: Value at 'fromEmailAddress' failed to satisfy constraint: "
        "Member must not be null",
    )
    assert got == want, f"an update without FromEmailAddress answered {got!r}, expected {want!r}"

    after_refusal = _snapshot(sesv2, name)
    assert after_refusal == original, (
        f"the refused partial update changed the template: {after_refusal!r}, expected {original!r}"
    )

    sesv2.update_custom_verification_email_template(TemplateName=name, **full)
    updated = _snapshot(sesv2, name)
    assert updated == full, f"the full update read back as {updated!r}, expected {full!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
