"""send-raw-email-malformed-recipient-beside-a-valid-one-rejects-the-message."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-raw-email-malformed-recipient-beside-a-valid-one-rejects-the-message"
GROUP = "sending"
SERVICES = ["ses"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SUCCESS = "success@simulator.amazonses.com"
_OOTO = "ooto@simulator.amazonses.com"
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-\d{6}")


def _sending_domain(route53, ses) -> str:
    """Apex of the public zone carrying the baseline marker tag, checked verified in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            marks = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone["Id"].split("/")[-1]
            )["ResourceTagSet"]["Tags"]
            if _ZONE_MARK not in marks:
                continue
            apex = zone["Name"].rstrip(".")
            status = ses.get_identity_verification_attributes(Identities=[apex])[
                "VerificationAttributes"
            ].get(apex, {}).get("VerificationStatus")
            assert status == "Success", (
                f"the baseline sending domain is not a verified SES identity here: {status!r}"
            )
            return apex
    raise AssertionError(
        "no public hosted zone carries the baseline marker tag; a verified sending domain "
        "is required"
    )


def _refusal(call):
    """Return (Code, Message) of the ClientError call() raises; raise if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected SendRawEmail to be refused, it returned {answer!r}")


def _mime(sender: str, to_header: str) -> bytes:
    return (
        f"From: {sender}\r\nTo: {to_header}\r\nSubject: recipient validation\r\n"
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n"
        "One malformed recipient refuses the whole message.\r\n"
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
    """SendRawEmail refuses the whole message with InvalidParameterValue when one recipient lacks
    an @domain, whether it is named in Destinations or only in the To header, while the same
    message to two well-formed recipients is accepted.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_SendRawEmail.html
    """
    ses = ctx.client("ses")
    domain = _sending_domain(ctx.client("route53"), ses)
    sender = f"{ctx.unique_name('sim2real-behav-rcpt-')}@{domain}"
    malformed = ctx.unique_name("sim2real-behav-norcpt-") + ".example.com"

    accepted = ses.send_raw_email(
        Source=sender,
        Destinations=[_SUCCESS, _OOTO],
        RawMessage={"Data": _mime(sender, f"{_SUCCESS}, {_OOTO}")},
    )
    assert _MESSAGE_ID.fullmatch(accepted.get("MessageId", "")), (
        f"two well-formed recipients must be accepted with a MessageId; got {accepted.get('MessageId')!r}"
    )

    expected = ("InvalidParameterValue", "Missing final '@domain'")
    via_destinations = _refusal(
        lambda: ses.send_raw_email(
            Source=sender,
            Destinations=[_SUCCESS, malformed],
            RawMessage={"Data": _mime(sender, _SUCCESS)},
        )
    )
    assert via_destinations == expected, (
        f"a Destinations list holding one address with no @domain must refuse the message "
        f"{expected!r}; got {via_destinations!r}"
    )

    via_header = _refusal(
        lambda: ses.send_raw_email(RawMessage={"Data": _mime(sender, f"{_SUCCESS}, {malformed}")})
    )
    assert via_header == expected, (
        f"a To header holding one address with no @domain, with recipients taken from the "
        f"headers, must refuse the message {expected!r}; got {via_header!r}"
    )

    # The header-only form succeeds once the malformed address is dropped.
    header_only = ses.send_raw_email(RawMessage={"Data": _mime(sender, _SUCCESS)})
    assert _MESSAGE_ID.fullmatch(header_only.get("MessageId", "")), (
        f"recipients taken from a well-formed To header must be accepted with a MessageId; "
        f"got {header_only.get('MessageId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
