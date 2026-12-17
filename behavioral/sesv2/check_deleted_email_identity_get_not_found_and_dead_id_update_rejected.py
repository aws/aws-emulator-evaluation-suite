"""deleted-email-identity-get-not-found-and-dead-id-update-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-email-identity-get-not-found-and-dead-id-update-rejected"
GROUP = "identity"
SERVICES = ["sesv2"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {answer!r}")


def _until_refused(fn, *, budget_s: float = 30.0) -> tuple[str, str]:
    """Repeat ``fn`` until it is refused, so a delete that takes a moment to show is waited out.

    The single-shot refusals that follow run only after this read has seen the delete.
    """
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() >= deadline:
            raise AssertionError(f"the call still succeeded {budget_s}s after the delete: {answer!r}")
        time.sleep(1.0)


def _teardown_identity(sesv2, identity: str):
    def undo() -> None:
        try:
            sesv2.delete_email_identity(EmailIdentity=identity)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteEmailIdentity, GetEmailIdentity fails with NotFoundException, an update on the
    deleted identity with BadRequestException, and the name can be created and read again.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_GetEmailIdentity.html
    """
    sesv2 = ctx.client("sesv2")
    identity = f"{ctx.unique_name('sim2real-did-').lower()}.example.com"
    missing = f"Email identity <{identity}> does not exist."

    sesv2.create_email_identity(
        EmailIdentity=identity, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown_identity(sesv2, identity))

    live = sesv2.get_email_identity(EmailIdentity=identity)
    assert live["IdentityType"] == "DOMAIN", f"GetEmailIdentity on the live identity: {live['IdentityType']!r}"
    initial = live["FeedbackForwardingStatus"]
    assert isinstance(initial, bool), f"FeedbackForwardingStatus is not a boolean: {initial!r}"
    sesv2.put_email_identity_feedback_attributes(EmailIdentity=identity, EmailForwardingEnabled=not initial)
    updated = sesv2.get_email_identity(EmailIdentity=identity)
    assert updated["FeedbackForwardingStatus"] is (not initial), (
        f"the live identity did not take EmailForwardingEnabled={not initial!r}: "
        f"{updated['FeedbackForwardingStatus']!r}"
    )

    sesv2.delete_email_identity(EmailIdentity=identity)

    got = _until_refused(lambda: sesv2.get_email_identity(EmailIdentity=identity))
    assert got == ("NotFoundException", missing), (
        f"GetEmailIdentity after the delete answered {got!r}, expected {('NotFoundException', missing)!r}"
    )

    # The read above has seen the delete, so the update and second delete are asked only once.
    update = _refusal(
        lambda: sesv2.put_email_identity_feedback_attributes(
            EmailIdentity=identity, EmailForwardingEnabled=not initial
        )
    )
    not_an_identity = f"Identity {identity} is invalid. Must be a verified email address or domain."
    assert update == ("BadRequestException", not_an_identity), (
        f"PutEmailIdentityFeedbackAttributes on the deleted identity answered {update!r}, "
        f"expected {('BadRequestException', not_an_identity)!r}"
    )

    again = _refusal(lambda: sesv2.delete_email_identity(EmailIdentity=identity))
    gone = f"Email identity {identity} does not exist."
    assert again == ("NotFoundException", gone), (
        f"a second DeleteEmailIdentity answered {again!r}, expected {('NotFoundException', gone)!r}"
    )

    sesv2.create_email_identity(EmailIdentity=identity, Tags=[{"Key": "sim2real", "Value": CHECK}])
    reborn = sesv2.get_email_identity(EmailIdentity=identity)
    assert reborn["IdentityType"] == "DOMAIN", (
        f"the recreated identity reads IdentityType {reborn['IdentityType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
