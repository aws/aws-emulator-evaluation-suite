"""require-tls-policy-set-by-put-carries-a-send-and-resets-on-a-later-put."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "require-tls-policy-set-by-put-carries-a-send-and-resets-on-a-later-put"
GROUP = "configuration-set-v2"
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


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """PutConfigurationSetDeliveryOptions with TlsPolicy REQUIRE is stored and a send through that set
    is accepted; a later put naming only MaxDeliverySeconds drops TlsPolicy back to unset.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/security-protocols.html
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_baseline(ctx.client("route53"), sesv2)

    cset = ctx.unique_name("sim2real-tlsreq-")
    sesv2.create_configuration_set(
        ConfigurationSetName=cset, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _drop(lambda n=cset: sesv2.delete_configuration_set(ConfigurationSetName=n), "NotFoundException")
    )

    fresh = sesv2.get_configuration_set(ConfigurationSetName=cset)["DeliveryOptions"]
    assert "TlsPolicy" not in fresh, (
        f"a configuration set created without delivery options already carries a TlsPolicy: {fresh!r}"
    )

    sesv2.put_configuration_set_delivery_options(ConfigurationSetName=cset, TlsPolicy="REQUIRE")
    stored = sesv2.get_configuration_set(ConfigurationSetName=cset)["DeliveryOptions"]
    assert stored.get("TlsPolicy") == "REQUIRE", (
        f"after a put of TlsPolicy REQUIRE GetConfigurationSet reads {stored!r}"
    )

    sender = f"{ctx.unique_name('sim2real-tls-sender-')}@{apex}"
    sent = sesv2.send_email(
        FromEmailAddress=sender,
        Destination={"ToAddresses": ["success@simulator.amazonses.com"]},
        Content={
            "Simple": {
                "Subject": {"Data": "require tls delivery"},
                "Body": {"Text": {"Data": "Sent through a configuration set that requires TLS."}},
            }
        },
        ConfigurationSetName=cset,
    )
    message_id = sent.get("MessageId")
    assert isinstance(message_id, str) and message_id.strip(), (
        f"SendEmail through the REQUIRE set returned MessageId {message_id!r}"
    )

    after_send = sesv2.get_configuration_set(ConfigurationSetName=cset)["DeliveryOptions"]
    assert after_send.get("TlsPolicy") == "REQUIRE", (
        f"sending through the set changed its delivery options to {after_send!r}"
    )

    sesv2.put_configuration_set_delivery_options(ConfigurationSetName=cset, MaxDeliverySeconds=900)
    partial = sesv2.get_configuration_set(ConfigurationSetName=cset)["DeliveryOptions"]
    observed = (partial.get("TlsPolicy"), partial.get("MaxDeliverySeconds"))
    assert observed == (None, 900), (
        f"a put naming only MaxDeliverySeconds=900 left (TlsPolicy, MaxDeliverySeconds) as {observed!r}, "
        "expected the REQUIRE policy dropped back to the unset default and 900 stored"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
