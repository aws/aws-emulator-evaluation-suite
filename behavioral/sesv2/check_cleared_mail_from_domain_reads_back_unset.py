"""cleared-mail-from-domain-reads-back-unset."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cleared-mail-from-domain-reads-back-unset"
GROUP = "identity"
SERVICES = ["sesv2"]


def _gone_ok(undo):
    """A cleanup that raises unless the delete worked or the identity was already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return go


def _mail_from_settles(sesv2, identity: str, done, *, budget_s: float = 30.0) -> dict:
    """Poll the identity's MailFromAttributes until ``done(attrs)`` holds; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        attrs = sesv2.get_email_identity(EmailIdentity=identity)["MailFromAttributes"]
        if done(attrs):
            return attrs
        if time.monotonic() > deadline:
            raise AssertionError(f"MailFromAttributes did not settle within {budget_s} s; last read {attrs!r}")
        time.sleep(1)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A domain identity with no custom MAIL FROM domain reports none, not a placeholder string;
    clearing one that was set drops its domain and status and resets REJECT_MESSAGE to the default.
    """
    sesv2 = ctx.client("sesv2")
    domain = f"{ctx.unique_name('sim2real-mailfrom-').lower()}.example.com"
    sesv2.create_email_identity(EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: sesv2.delete_email_identity(EmailIdentity=domain)))

    fresh = sesv2.get_email_identity(EmailIdentity=domain)["MailFromAttributes"]
    assert fresh == {"BehaviorOnMxFailure": "USE_DEFAULT_VALUE"}, (
        f"a new identity should carry no MAIL FROM domain or status, got {fresh!r}"
    )

    bounce = f"bounce.{domain}"
    sesv2.put_email_identity_mail_from_attributes(
        EmailIdentity=domain, MailFromDomain=bounce, BehaviorOnMxFailure="REJECT_MESSAGE"
    )
    set_attrs = _mail_from_settles(sesv2, domain, lambda a: a.get("MailFromDomain") == bounce)
    assert set_attrs.get("MailFromDomain") == bounce, (
        f"the MAIL FROM domain should read back as {bounce!r}, got {set_attrs!r}"
    )
    assert set_attrs.get("BehaviorOnMxFailure") == "REJECT_MESSAGE", (
        f"the MX-failure behaviour should read back as REJECT_MESSAGE, got {set_attrs!r}"
    )
    assert set_attrs.get("MailFromDomainStatus") == "PENDING", (
        f"an unpublished MAIL FROM domain should be PENDING, got {set_attrs!r}"
    )

    sesv2.put_email_identity_mail_from_attributes(EmailIdentity=domain)
    cleared = _mail_from_settles(sesv2, domain, lambda a: "MailFromDomain" not in a)
    assert cleared == {"BehaviorOnMxFailure": "USE_DEFAULT_VALUE"}, (
        f"clearing should drop the MAIL FROM domain and status and reset the MX-failure "
        f"behaviour to USE_DEFAULT_VALUE, got {cleared!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
