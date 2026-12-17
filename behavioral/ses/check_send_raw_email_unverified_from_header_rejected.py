"""send-raw-email-unverified-from-header-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-raw-email-unverified-from-header-rejected"
GROUP = "sending"
SERVICES = ["ses"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SINK = "success@simulator.amazonses.com"
# SES message ids: 16 hex, a hyphenated UUID, then a 6-hex suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}-[0-9a-f]{6}")


def _verified_apex(route53, ses):
    """The apex of the public zone carrying _ZONE_MARK whose SES domain identity reads Success."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            marks = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_MARK not in marks["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            attrs = ses.get_identity_verification_attributes(Identities=[apex])
            state = attrs["VerificationAttributes"].get(apex, {}).get("VerificationStatus")
            if state == "Success":
                return apex
    raise AssertionError(
        "no public hosted zone tagged as the DNS baseline holds an SES-verified domain, so the "
        "account has no verified domain to send from"
    )


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected SES to refuse the send, but it accepted it: {result!r}")


def _mime(header_from: str, subject: str) -> bytes:
    """A single-part text message whose From header is ``header_from``."""
    return (
        f"From: {header_from}\r\n"
        f"To: {_SINK}\r\n"
        f"Subject: {subject}\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=us-ascii\r\n"
        "\r\n"
        "sent to the mailbox simulator\r\n"
    ).encode("ascii")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SendRawEmail checks the message's From header even when the Source parameter is verified:
    a From on an unverified domain is refused with MessageRejected naming the header's address.
    """
    route53 = ctx.client("route53")
    ses = ctx.client("ses")
    apex = _verified_apex(route53, ses)

    sender = f"{ctx.unique_name('sim2real-behav-rawfrom-').lower()}@{apex}"
    stray_domain = f"{ctx.unique_name('sim2real-behav-rawfrom-').lower()}.example.com"
    header_stray = f"author@{stray_domain}"

    # Positive control: Source and From header both on the verified domain.
    sent = ses.send_raw_email(
        Source=sender,
        Destinations=[_SINK],
        RawMessage={"Data": _mime(sender, "raw from header probe")},
    )
    assert _MESSAGE_ID.fullmatch(str(sent.get("MessageId"))), (
        f"a raw send whose From header is on the verified domain should return a MessageId, "
        f"got {sent!r}"
    )

    # Only the From header changes; the verified Source parameter is the same.
    got = _refusal(
        lambda: ses.send_raw_email(
            Source=sender,
            Destinations=[_SINK],
            RawMessage={"Data": _mime(header_stray, "raw from header probe")},
        )
    )
    want = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {header_stray}",
    )
    assert got == want, f"expected {want!r} for an unverified From header, got {got!r}"

    after = ses.get_identity_verification_attributes(Identities=[header_stray, stray_domain])
    assert after["VerificationAttributes"] == {}, (
        "a refused raw send must not register its From address or that domain as an identity, "
        f"got {after['VerificationAttributes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
