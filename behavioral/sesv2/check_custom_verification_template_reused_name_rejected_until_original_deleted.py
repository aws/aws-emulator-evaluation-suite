"""custom-verification-template-reused-name-rejected-until-original-deleted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-verification-template-reused-name-rejected-until-original-deleted"
GROUP = "custom-verification"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_BODY = "<html><body><p>Confirm this address to start receiving mail.</p></body></html>"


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


def _make(sesv2, name: str, sender: str, subject: str) -> None:
    sesv2.create_custom_verification_email_template(
        TemplateName=name,
        FromEmailAddress=sender,
        TemplateSubject=subject,
        TemplateContent=_BODY,
        SuccessRedirectionURL="https://example.com/confirmed",
        FailureRedirectionURL="https://example.com/not-confirmed",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _drop(sesv2, name: str):
    def undo() -> None:
        try:
            sesv2.delete_custom_verification_email_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A second CreateCustomVerificationEmailTemplate under a live name is refused with
    AlreadyExistsException and leaves the first template as it was; once that one is deleted
    the same name is accepted again.
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_apex(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-cvt-from-').lower()}@{apex}"

    name = ctx.unique_name("sim2real-cvt-")
    first_subject = "Confirm your address"
    _make(sesv2, name, sender, first_subject)
    ctx.on_cleanup(_drop(sesv2, name))

    second_subject = "Confirm your address again"
    got = _refusal(lambda: _make(sesv2, name, sender, second_subject))
    want = ("AlreadyExistsException", f"Custom verification email template <{name}> already exists")
    assert got == want, f"a second create under a live name answered {got!r}, expected {want!r}"

    held = sesv2.get_custom_verification_email_template(TemplateName=name)
    assert held["TemplateSubject"] == first_subject, (
        f"the refused create changed the stored subject to {held['TemplateSubject']!r}; "
        f"expected {first_subject!r}"
    )

    # Legal neighbour: the same request under a name nobody holds is accepted.
    sibling = ctx.unique_name("sim2real-cvt-sib-")
    _make(sesv2, sibling, sender, second_subject)
    ctx.on_cleanup(_drop(sesv2, sibling))
    sib = sesv2.get_custom_verification_email_template(TemplateName=sibling)
    assert (sib["TemplateName"], sib["TemplateSubject"]) == (sibling, second_subject), (
        f"the neighbour template read back as {sib['TemplateName']!r}/{sib['TemplateSubject']!r}"
    )

    sesv2.delete_custom_verification_email_template(TemplateName=name)
    gone = _refusal(lambda: sesv2.get_custom_verification_email_template(TemplateName=name))
    want_gone = ("NotFoundException", f"Custom verification email template <{name}> does not exist")
    assert gone == want_gone, f"reading the deleted template answered {gone!r}, expected {want_gone!r}"

    _make(sesv2, name, sender, second_subject)
    again = sesv2.get_custom_verification_email_template(TemplateName=name)
    assert again["TemplateSubject"] == second_subject, (
        f"the name freed by the delete holds subject {again['TemplateSubject']!r}, "
        f"expected {second_subject!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
