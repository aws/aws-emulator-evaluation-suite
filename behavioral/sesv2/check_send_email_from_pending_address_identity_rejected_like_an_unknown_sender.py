"""send-email-from-pending-address-identity-rejected-like-an-unknown-sender."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-from-pending-address-identity-rejected-like-an-unknown-sender"
GROUP = "identity-v2"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SIMULATOR = "success@simulator.amazonses.com"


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


def _refused(call) -> tuple[str, str]:
    """(Code, Message) of the ClientError call() raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the send was expected to be refused, yet it returned {answer!r}")


def _drop(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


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
    """An address identity that exists but is still pending does not authorise SendEmail: the send
    is refused with the same MessageRejected naming the address as once the identity is deleted,
    while the same message from an address on a verified domain is accepted.
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_baseline(ctx.client("route53"), sesv2)
    content = {
        "Simple": {
            "Subject": {"Data": "pending sender probe"},
            "Body": {"Text": {"Data": "Only a verified identity may send this."}},
        }
    }

    def send_from(address: str) -> dict:
        return sesv2.send_email(
            FromEmailAddress=address,
            Destination={"ToAddresses": [_SIMULATOR]},
            Content=content,
        )

    verified_sender = f"{ctx.unique_name('sim2real-okfrom-')}@{apex}"
    accepted = send_from(verified_sender).get("MessageId")
    assert isinstance(accepted, str) and accepted.strip(), (
        f"the control send from an address on the verified domain returned MessageId {accepted!r}"
    )

    pending = ctx.unique_name("sim2real-pendfrom-").lower() + "@example.com"
    created = sesv2.create_email_identity(
        EmailIdentity=pending, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _drop(lambda a=pending: sesv2.delete_email_identity(EmailIdentity=a), "NotFoundException")
    )
    assert created.get("VerifiedForSendingStatus") is False, (
        f"a new address identity reports VerifiedForSendingStatus {created.get('VerifiedForSendingStatus')!r}"
    )
    state = sesv2.get_email_identity(EmailIdentity=pending)
    observed = (state.get("IdentityType"), state.get("VerificationStatus"))
    assert observed == ("EMAIL_ADDRESS", "PENDING"), (
        f"GetEmailIdentity on the new address reports (IdentityType, VerificationStatus) {observed!r}"
    )

    refusal = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {pending}",
    )
    got = _refused(lambda: send_from(pending))
    assert got == refusal, f"SendEmail from the pending identity returned {got!r}, expected {refusal!r}"

    sesv2.delete_email_identity(EmailIdentity=pending)
    gone = _refused(lambda: sesv2.get_email_identity(EmailIdentity=pending))
    assert gone == ("NotFoundException", f"Email identity <{pending}> does not exist."), (
        f"GetEmailIdentity after the delete returned {gone!r}"
    )
    got = _refused(lambda: send_from(pending))
    assert got == refusal, (
        f"SendEmail from the same address once its identity is gone returned {got!r}, expected {refusal!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
