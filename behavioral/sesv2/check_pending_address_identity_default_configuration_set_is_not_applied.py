"""pending-address-identity-default-configuration-set-is-not-applied."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-address-identity-default-configuration-set-is-not-applied"
GROUP = "configuration-sets"
SERVICES = ["sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SIMULATOR = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a lowercase UUID, then a six-digit sequence number.
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)


def _verified_domain(route53, sesv2) -> str:
    """Apex of the public zone carrying the baseline tag, whose SES domain identity sends."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zid = zone["Id"].split("/")[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zid)
            if _ZONE_TAG not in found["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            state = sesv2.get_email_identity(EmailIdentity=apex)
            assert state["VerifiedForSendingStatus"] is True, (
                f"baseline domain identity is not verified for sending: "
                f"{state.get('VerificationStatus')!r}"
            )
            return apex
    raise AssertionError("no public hosted zone carries the DNS baseline tag")


def _drop(undo, *gone_codes: str):
    """Cleanup that runs ``undo`` and accepts only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _wait_for(read, ok, what: str, budget_s: float = 60.0):
    """Re-read until ``ok`` holds; raise with the last answer when the budget is spent."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {seen!r}")
        time.sleep(2.0)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """An address identity still pending its own verification stores a default configuration
    set but SendEmail does not apply it: mail from that address sends through the verified
    domain even when the default is paused, while naming the paused set refuses the message.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/managing-configuration-sets.html
    """
    sesv2 = ctx.client("sesv2")
    domain = _verified_domain(ctx.client("route53"), sesv2)
    marker = [{"Key": "sim2real", "Value": CHECK}]

    paused = ctx.unique_name("sim2real-pdcs-paused-")
    sesv2.create_configuration_set(
        ConfigurationSetName=paused, SendingOptions={"SendingEnabled": False}, Tags=marker
    )
    ctx.on_cleanup(_drop(lambda n=paused: sesv2.delete_configuration_set(ConfigurationSetName=n),
                         "NotFoundException"))

    sender = f"{ctx.unique_name('sim2real-pdcs-')}@{domain}"
    sesv2.create_email_identity(
        EmailIdentity=sender, ConfigurationSetName=paused, Tags=marker
    )
    ctx.on_cleanup(_drop(lambda a=sender: sesv2.delete_email_identity(EmailIdentity=a),
                         "NotFoundException"))

    state = _wait_for(lambda: sesv2.get_email_identity(EmailIdentity=sender),
                      lambda r: r.get("ConfigurationSetName") == paused,
                      "the paused set reading as the address identity's default")
    assert state["IdentityType"] == "EMAIL_ADDRESS", f"identity type {state['IdentityType']!r}"
    assert state["VerificationStatus"] == "PENDING", (
        f"an address identity nobody confirmed must read PENDING, got "
        f"{state['VerificationStatus']!r}"
    )
    assert state["VerifiedForSendingStatus"] is True, (
        "an address under a verified domain must be sendable while its own verification is "
        f"pending; VerifiedForSendingStatus is {state['VerifiedForSendingStatus']!r}"
    )

    content = {"Simple": {"Subject": {"Data": f"{CHECK} probe"},
                          "Body": {"Text": {"Data": "default configuration set probe"}}}}

    unnamed = sesv2.send_email(
        FromEmailAddress=sender, Destination={"ToAddresses": [_SIMULATOR]}, Content=content
    )
    message_id = unnamed.get("MessageId")
    assert isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id), (
        f"a send naming no set must not run through the pending identity's paused default and "
        f"must return an SES message id (16 hex, a UUID, a six-digit sequence); got {unnamed!r}"
    )

    named = _refusal(lambda: sesv2.send_email(
        FromEmailAddress=sender,
        Destination={"ToAddresses": [_SIMULATOR]},
        Content=content,
        ConfigurationSetName=paused,
    ))
    assert named == ("SendingPausedException",
                     f"Sending is paused for configuration set {paused}"), (
        f"naming the paused set on the request must refuse the message; got {named!r}"
    )

    after = sesv2.get_email_identity(EmailIdentity=sender)
    assert after.get("ConfigurationSetName") == paused, (
        f"the stored default changed to {after.get('ConfigurationSetName')!r}, expected {paused!r}"
    )
    assert after["VerificationStatus"] == "PENDING", (
        f"sending must not verify the address identity; it reads {after['VerificationStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
