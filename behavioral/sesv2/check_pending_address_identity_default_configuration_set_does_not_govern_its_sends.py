"""pending-address-identity-default-configuration-set-does-not-govern-its-sends."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-address-identity-default-configuration-set-does-not-govern-its-sends"
GROUP = "identity"
SERVICES = ["sesv2"]

_BASELINE_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SIMULATOR = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)


def _verified_sending_domain(route53, sesv2) -> str:
    """Apex of the public hosted zone carrying the DNS baseline tag, verified for sending in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            labels = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_ZONE_TAG not in labels["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            status = sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
            assert status is True, f"the DNS baseline domain is not verified for sending: {status!r}"
            return apex
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so there is no verified "
        "domain to send from"
    )


def _gone_ok(undo):
    """A cleanup that raises unless the delete worked or the resource was already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return go


def _refusal(call) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted one fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was accepted although it should be refused: {answer!r}")


def _identity_with_default(sesv2, address: str, wanted: str, *, budget_s: float = 30.0) -> dict:
    """GetEmailIdentity polled until it records ``wanted`` as the default configuration set."""
    deadline = time.monotonic() + budget_s
    while True:
        identity = sesv2.get_email_identity(EmailIdentity=address)
        seen = identity.get("ConfigurationSetName")
        if seen == wanted:
            return identity
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the identity's default configuration set stayed {seen!r} for {budget_s} s, "
                f"expected {wanted!r}"
            )
        time.sleep(1)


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
    """An address identity still PENDING its own verification, sending under its verified parent
    domain, keeps a paused default configuration set but sends without it; naming that set in the
    request is what makes SES refuse the send with SendingPausedException.
    """
    sesv2 = ctx.client("sesv2")
    domain = _verified_sending_domain(ctx.client("route53"), sesv2)
    label = [{"Key": "sim2real", "Value": CHECK}]
    paused = ctx.unique_name("sim2real-pend-paused-")
    address = f"{ctx.unique_name('sim2real-pend-addr-')}@{domain}"

    sesv2.create_configuration_set(
        ConfigurationSetName=paused, SendingOptions={"SendingEnabled": False}, Tags=label
    )
    ctx.on_cleanup(_gone_ok(lambda: sesv2.delete_configuration_set(ConfigurationSetName=paused)))
    sesv2.create_email_identity(EmailIdentity=address, Tags=label)
    ctx.on_cleanup(_gone_ok(lambda: sesv2.delete_email_identity(EmailIdentity=address)))
    sesv2.put_email_identity_configuration_set_attributes(
        EmailIdentity=address, ConfigurationSetName=paused
    )

    identity = _identity_with_default(sesv2, address, paused)
    assert identity.get("ConfigurationSetName") == paused, (
        f"the identity should record {paused!r} as its default, got "
        f"{identity.get('ConfigurationSetName')!r}"
    )
    assert identity["VerificationStatus"] == "PENDING", (
        f"the new address identity's own verification should be PENDING, got "
        f"{identity['VerificationStatus']!r}"
    )
    assert identity["VerifiedForSendingStatus"] is True, (
        f"an address under a verified domain is verified for sending, got "
        f"{identity['VerifiedForSendingStatus']!r}"
    )
    options = sesv2.get_configuration_set(ConfigurationSetName=paused)["SendingOptions"]
    assert options == {"SendingEnabled": False}, f"the default set should be paused, got {options!r}"

    content = {"Simple": {"Subject": {"Data": "status"}, "Body": {"Text": {"Data": "ready"}}}}
    named = _refusal(
        lambda: sesv2.send_email(
            FromEmailAddress=address,
            Destination={"ToAddresses": [_SIMULATOR]},
            Content=content,
            ConfigurationSetName=paused,
        )
    )
    assert named == ("SendingPausedException", f"Sending is paused for configuration set {paused}"), (
        f"naming the paused set in the send gave {named!r}"
    )

    try:
        sent = sesv2.send_email(
            FromEmailAddress=address, Destination={"ToAddresses": [_SIMULATOR]}, Content=content
        )
    except ClientError as exc:
        raise AssertionError(
            f"the send naming no configuration set should be accepted despite the paused default, "
            f"got {exc.response['Error'].get('Code')!r}"
        ) from exc
    message_id = sent.get("MessageId")
    assert isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id), (
        f"the accepted send must return an SES message id, got a {type(message_id).__name__} "
        f"of length {len(message_id or '')}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
