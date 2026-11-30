"""reject-message-mail-from-on-unverified-domain-send-rejected-for-identity."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reject-message-mail-from-on-unverified-domain-send-rejected-for-identity"
GROUP = "mail-from"
SERVICES = ["sesv2"]

_TO = "success@simulator.amazonses.com"


def _undo(delete, *already_gone):
    """Cleanup that re-raises every failure except the identity already being gone."""

    def _call() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return _call


def _answer(call) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted one fails the check."""
    try:
        ok = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused but returned {ok!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A domain that is not verified keeps a REJECT_MESSAGE custom MAIL FROM setting, yet SendEmail
    and SendBulkEmail from it are refused with MessageRejected for the unverified address, the same refusal as when
    the MX-failure behaviour is USE_DEFAULT_VALUE.
    """
    ses = ctx.client("sesv2")
    domain = f"{ctx.unique_name('sim2real-mf-')}.example"
    ses.create_email_identity(EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _undo(lambda: ses.delete_email_identity(EmailIdentity=domain), "NotFoundException")
    )
    mail_from = f"bounce.{domain}"
    author = f"news@{domain}"

    def single():
        return ses.send_email(
            FromEmailAddress=author,
            Destination={"ToAddresses": [_TO]},
            Content={
                "Simple": {
                    "Subject": {"Data": "mail from"},
                    "Body": {"Text": {"Data": "envelope sender probe"}},
                }
            },
        )

    def many():
        return ses.send_bulk_email(
            FromEmailAddress=author,
            DefaultContent={
                "Template": {
                    "TemplateContent": {"Subject": "mail from", "Text": "to {{x}}"},
                    "TemplateData": '{"x": "Mary Major"}',
                }
            },
            BulkEmailEntries=[{"Destination": {"ToAddresses": [_TO]}}],
        )

    not_verified = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {author}",
    )
    for behaviour in ("REJECT_MESSAGE", "USE_DEFAULT_VALUE"):
        ses.put_email_identity_mail_from_attributes(
            EmailIdentity=domain, MailFromDomain=mail_from, BehaviorOnMxFailure=behaviour
        )
        identity = ses.get_email_identity(EmailIdentity=domain)
        attrs = identity["MailFromAttributes"]
        assert (attrs["MailFromDomain"], attrs["BehaviorOnMxFailure"]) == (mail_from, behaviour), (
            f"after setting {behaviour}, GetEmailIdentity reports MAIL FROM {attrs!r}"
        )
        assert identity["VerifiedForSendingStatus"] is False, (
            f"the domain was never verified, yet VerifiedForSendingStatus is "
            f"{identity['VerifiedForSendingStatus']!r}"
        )
        got_single = _answer(single)
        assert got_single == not_verified, f"SendEmail under {behaviour} gave {got_single!r}"
        got_bulk = _answer(many)
        assert got_bulk == not_verified, f"SendBulkEmail under {behaviour} gave {got_bulk!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
