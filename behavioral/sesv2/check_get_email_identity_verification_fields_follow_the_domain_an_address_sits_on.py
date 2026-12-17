"""get-email-identity-verification-fields-follow-the-domain-an-address-sits-on."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-email-identity-verification-fields-follow-the-domain-an-address-sits-on"
GROUP = "identity-v2"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}


def _verified_baseline(route53, sesv2) -> str:
    """Apex of the public zone carrying the baseline mark, once SES reports it verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            marks = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_MARK not in marks["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            if sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
                return apex
    raise AssertionError("no SES-verified public zone carries the dns-baseline mark in this account")


def _drop(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _fields(sesv2, identity: str) -> tuple:
    """The verification fields GetEmailIdentity reports for one identity."""
    got = sesv2.get_email_identity(EmailIdentity=identity)
    return (
        got.get("IdentityType"),
        got.get("VerifiedForSendingStatus"),
        got.get("VerificationStatus"),
        got["DkimAttributes"].get("Status"),
        got.get("MailFromAttributes"),
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:dns-baseline")
def run(ctx) -> None:
    """GetEmailIdentity on two new pending address identities takes sending verification and DKIM from
    the domain each sits on: verified with DKIM SUCCESS on a verified domain, unverified with DKIM
    NOT_STARTED on an unverified one; neither carries a custom MAIL FROM domain.
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_baseline(ctx.client("route53"), sesv2)

    covered = f"{ctx.unique_name('sim2real-covered-').lower()}@{apex}"
    bare = ctx.unique_name("sim2real-bare-").lower() + "@example.com"
    for address in (covered, bare):
        sesv2.create_email_identity(EmailIdentity=address, Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(
            _drop(lambda a=address: sesv2.delete_email_identity(EmailIdentity=a), "NotFoundException")
        )

    # No custom MAIL FROM domain was set, so only the MX-failure default is reported.
    no_mail_from = {"BehaviorOnMxFailure": "USE_DEFAULT_VALUE"}
    # The address's own verification mail is never acknowledged, so it stays PENDING even though the
    # verified domain already makes it usable for sending.
    expected_covered = ("EMAIL_ADDRESS", True, "PENDING", "SUCCESS", no_mail_from)
    got = _fields(sesv2, covered)
    assert got == expected_covered, (
        f"an address on the verified domain reads (type, verified, status, dkim, mail-from) {got!r}, "
        f"expected {expected_covered!r}"
    )

    expected_bare = ("EMAIL_ADDRESS", False, "PENDING", "NOT_STARTED", no_mail_from)
    got = _fields(sesv2, bare)
    assert got == expected_bare, (
        f"an address on an unverified domain reads (type, verified, status, dkim, mail-from) {got!r}, "
        f"expected {expected_bare!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
