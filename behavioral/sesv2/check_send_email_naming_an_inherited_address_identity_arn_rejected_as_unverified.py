"""send-email-naming-an-inherited-address-identity-arn-rejected-as-unverified."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-naming-an-inherited-address-identity-arn-rejected-as-unverified"
GROUP = "sending-identity-resolution"
SERVICES = ["sesv2"]

_BASELINE_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"


def _verified_baseline_domain(route53, sesv2) -> str:
    """Apex of the public hosted zone carrying the baseline tag, checked verified in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            tag_set = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_ZONE_TAG not in tag_set["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            status = sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
            assert status is True, f"baseline domain {apex!r} reads VerifiedForSendingStatus={status!r}"
            return apex
    raise AssertionError(
        "no public hosted zone carries the baseline tag, so there is no verified domain to send from"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _send(sesv2, sender: str, **extra):
    """SendEmail to the success simulator, backing off only on the sending-rate throttle."""
    request = {
        "FromEmailAddress": sender,
        "Destination": {"ToAddresses": [_RECIPIENT]},
        "Content": {
            "Simple": {
                "Subject": {"Data": "sending identity resolution"},
                "Body": {"Text": {"Data": "Sent to the mailbox simulator."}},
            }
        },
        **extra,
    }
    for attempt in range(6):
        try:
            return sesv2.send_email(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(2.0, 0.5 * 2**attempt))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _message_id(response) -> str:
    """The MessageId of an accepted send, shape-checked."""
    message_id = response.get("MessageId")
    assert isinstance(message_id, str) and message_id.strip(), (
        f"an accepted send must carry a MessageId; got {message_id!r}"
    )
    return message_id


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """An address identity under a verified domain reads verified, yet SendEmail naming its ARN as
    the sending identity is refused as unverified; the domain's ARN for the same From is accepted.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html
    """
    sesv2 = ctx.client("sesv2")
    domain = _verified_baseline_domain(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-inharn-')}@{domain}".lower()
    sesv2.create_email_identity(EmailIdentity=sender, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: sesv2.delete_email_identity(EmailIdentity=sender), "NotFoundException")
    )
    address_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{sender}"
    domain_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{domain}"

    described = sesv2.get_email_identity(EmailIdentity=sender)
    assert described["IdentityType"] == "EMAIL_ADDRESS", (
        f"{sender!r} reads IdentityType={described['IdentityType']!r}, expected 'EMAIL_ADDRESS'"
    )
    assert described["VerifiedForSendingStatus"] is True, (
        f"an address under the verified domain reads VerifiedForSendingStatus="
        f"{described['VerifiedForSendingStatus']!r}, expected True"
    )

    plain = _message_id(_send(sesv2, sender))
    through_domain = _message_id(_send(sesv2, sender, FromEmailAddressIdentityArn=domain_arn))
    assert through_domain != plain, (
        f"two accepted sends share one MessageId {plain!r}"
    )

    expected = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {address_arn}",
    )
    refused = _refusal(lambda: _send(sesv2, sender, FromEmailAddressIdentityArn=address_arn))
    assert refused == expected, (
        f"naming the address identity's own ARN must be refused as unverified with {expected!r}; "
        f"got {refused!r}"
    )

    after = sesv2.get_email_identity(EmailIdentity=sender)
    assert after["VerifiedForSendingStatus"] is True, (
        f"the refused send changed the identity: VerifiedForSendingStatus="
        f"{after['VerifiedForSendingStatus']!r}"
    )
    again = _message_id(_send(sesv2, sender, FromEmailAddressIdentityArn=domain_arn))
    assert again not in (plain, through_domain), (
        f"after the refusal the domain-ARN send must be accepted with a new MessageId; got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
