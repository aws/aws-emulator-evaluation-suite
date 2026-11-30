"""send-custom-verification-email-unknown-template-recipient-reads-as-unknown-identity."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-custom-verification-email-unknown-template-recipient-reads-as-unknown-identity"
GROUP = "custom-verification-v2"
SERVICES = ["sesv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A refused SESv2 SendCustomVerificationEmail (template never created) leaves no trace: the
    recipient reads back as an unknown identity with the exact NotFoundException message and is
    missing from ListEmailIdentities, while an identity created beside it reads and lists normally.
    """
    ses = ctx.client("sesv2")

    control = ctx.unique_name("sim2real-cvet-known-") + "@example.com"
    ses.create_email_identity(EmailIdentity=control, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ses.delete_email_identity(EmailIdentity=control))
    control_type = ses.get_email_identity(EmailIdentity=control).get("IdentityType")
    assert control_type == "EMAIL_ADDRESS", (
        f"GetEmailIdentity on the identity just created reports IdentityType {control_type!r}"
    )

    recipient = ctx.unique_name("sim2real-cvet-unknown-") + "@example.com"
    template = ctx.unique_name("sim2real-cvet-template-")
    # Whether the sandbox gate or the template lookup refuses first is account standing, so only
    # the code is graded here; the property under test is what the refusal leaves behind.
    code, _ = _refusal(
        lambda: ses.send_custom_verification_email(EmailAddress=recipient, TemplateName=template)
    )
    assert code == "BadRequestException", (
        f"SendCustomVerificationEmail with a template that was never created raised {code!r}"
    )

    expected = ("NotFoundException", f"Email identity <{recipient}> does not exist.")
    got = _refusal(lambda: ses.get_email_identity(EmailIdentity=recipient))
    assert got == expected, f"GetEmailIdentity on the refused send's recipient returned {got!r}"

    listed = _listed_identities(ses)
    assert control in listed and recipient not in listed, (
        f"ListEmailIdentities should hold the control identity and not the refused recipient: "
        f"control listed={control in listed}, recipient listed={recipient in listed}"
    )


def _listed_identities(ses) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"PageSize": 1000}
    while True:
        page = ses.list_email_identities(**kwargs)
        names.update(item["IdentityName"] for item in page.get("EmailIdentities", []))
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token


def _refusal(fn) -> tuple[str, str]:
    """Run fn() and return the (Code, Message) it is refused with; a success fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
