"""send-email-from-pending-domain-identity-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-from-pending-domain-identity-rejected"
GROUP = "identity"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SINK = "success@simulator.amazonses.com"
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)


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


def _send(sesv2, sender: str, subject: str) -> dict:
    return sesv2.send_email(
        FromEmailAddress=sender,
        Destination={"ToAddresses": [_SINK]},
        Content={"Simple": {"Subject": {"Data": subject}, "Body": {"Text": {"Data": "status note"}}}},
        EmailTags=[{"Name": "origin", "Value": "pending-domain"}],
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A domain identity whose DNS records were never published reads VerifiedForSendingStatus
    false on create and on read, and SendEmail from an address in it is refused with MessageRejected,
    while the same message from the verified domain is accepted.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/getting-started-sending.html
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_apex(ctx.client("route53"), sesv2)

    domain = f"{ctx.unique_name('sim2real-pend-').lower()}.example.com"
    made = sesv2.create_email_identity(
        EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )

    def _undo() -> None:
        try:
            sesv2.delete_email_identity(EmailIdentity=domain)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_undo)
    assert made["VerifiedForSendingStatus"] is False, (
        f"create reported VerifiedForSendingStatus {made['VerifiedForSendingStatus']!r} for a "
        f"domain with no published records; expected False"
    )

    read = sesv2.get_email_identity(EmailIdentity=domain)
    seen = (read["IdentityType"], read["VerifiedForSendingStatus"], read["VerificationStatus"])
    assert seen == ("DOMAIN", False, "PENDING"), (
        f"GetEmailIdentity read (type, verified, status) {seen!r}, expected ('DOMAIN', False, 'PENDING')"
    )

    local = ctx.unique_name("notices-").lower()
    blocked = f"{local}@{domain}"
    got = _refusal(lambda: _send(sesv2, blocked, "pending domain"))
    want = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {blocked}",
    )
    assert got == want, f"sending from the pending domain answered {got!r}, expected {want!r}"

    # Legal neighbour: the same message from an address in the verified domain is accepted.
    accepted = _send(sesv2, f"{local}@{apex}", "verified domain")
    assert _MESSAGE_ID.fullmatch(accepted["MessageId"]), (
        f"the verified sender got a MessageId of {len(accepted['MessageId'])} chars that is not "
        f"16 hex, a UUID and a 6-digit suffix"
    )

    still = sesv2.get_email_identity(EmailIdentity=domain)["VerifiedForSendingStatus"]
    assert still is False, f"the pending domain reads VerifiedForSendingStatus {still!r} after the sends"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
