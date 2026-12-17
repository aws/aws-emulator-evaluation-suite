"""send-bulk-email-through-paused-configuration-set-entry-reports-sending-paused."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-through-paused-configuration-set-entry-reports-sending-paused"
GROUP = "sending-pause"
SERVICES = ["sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a UUID, then a 6-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}-[0-9]{6}")


def _sending_domain(route53, ses) -> str:
    """Apex of the public zone carrying _ZONE_TAG, checked verified for sending in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            listed = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG not in listed["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            verified = ses.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
            assert verified is True, f"the tagged zone's domain reads VerifiedForSendingStatus={verified!r}"
            return apex
    raise AssertionError("no public hosted zone carries the verified sending domain tag")


def _teardown(undo, *not_found: str):
    """Cleanup running undo(); only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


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
    """SendBulkEmail from a verified sender through a set with sending disabled answers 200 with
    the entry refused as CONFIGURATION_SET_SENDING_PAUSED and no message id, while a sibling set
    delivers, and the set delivers again once sending is re-enabled on it.
    """
    ses = ctx.client("sesv2")
    domain = _sending_domain(ctx.client("route53"), ses)
    sender = f"{ctx.unique_name('sim2real-bulkhold-').lower()}@{domain}"
    held = ctx.unique_name("sim2real-bulkhold-off-")
    open_set = ctx.unique_name("sim2real-bulkhold-on-")
    for name in (held, open_set):
        ses.create_configuration_set(
            ConfigurationSetName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: ses.delete_configuration_set(ConfigurationSetName=n),
                "NotFoundException",
            )
        )

    def bulk(set_name: str):
        return lambda: ses.send_bulk_email(
            FromEmailAddress=sender,
            DefaultContent={
                "Template": {
                    "TemplateContent": {"Subject": "held set", "Text": "Hello {{who}}"},
                    "TemplateData": '{"who": "Mary Major"}',
                }
            },
            BulkEmailEntries=[{"Destination": {"ToAddresses": [_RECIPIENT]}}],
            ConfigurationSetName=set_name,
        )

    def entries(reply) -> list:
        """Each entry result with its message id, checked for SES form, reduced to "minted"."""
        shaped = []
        for entry in reply["BulkEmailEntryResults"]:
            item = {k: v for k, v in entry.items() if k != "MessageId"}
            if "MessageId" in entry:
                minted = entry["MessageId"]
                assert isinstance(minted, str) and _MESSAGE_ID.fullmatch(minted), (
                    f"a bulk entry carried a MessageId of length {len(str(minted))} not in SES form"
                )
                item["MessageId"] = "minted"
            shaped.append(item)
        return shaped

    delivered = [{"Status": "SUCCESS", "MessageId": "minted"}]
    before = entries(bulk(held)())
    assert before == delivered, f"before the pause the set's bulk entry statuses were {before!r}"

    ses.put_configuration_set_sending_options(ConfigurationSetName=held, SendingEnabled=False)
    options = ses.get_configuration_set(ConfigurationSetName=held)["SendingOptions"]
    assert options == {"SendingEnabled": False}, f"the disabled set reads SendingOptions {options!r}"

    paused = [{"Status": "CONFIGURATION_SET_SENDING_PAUSED", "Error": f"Sending is paused for configuration set {held}"}]
    got = None
    for _ in range(15):
        # The switch reaches the send path a few seconds after the set records it.
        got = entries(bulk(held)())
        if got != delivered:
            break
        time.sleep(2)
    assert got == paused, f"SendBulkEmail through the disabled set answered entries {got!r}"

    sibling = entries(bulk(open_set)())
    assert sibling == delivered, f"the sibling set's bulk entries were {sibling!r}"
    again = entries(bulk(held)())
    assert again == paused, f"a second SendBulkEmail through the disabled set answered {again!r}"
    still = ses.get_configuration_set(ConfigurationSetName=held)["SendingOptions"]
    assert still == {"SendingEnabled": False}, f"the held set now reads SendingOptions {still!r}"

    ses.put_configuration_set_sending_options(ConfigurationSetName=held, SendingEnabled=True)
    resumed = None
    for _ in range(15):
        resumed = entries(bulk(held)())
        if resumed != paused:
            break
        time.sleep(2)
    assert resumed == delivered, f"after re-enabling, the set's bulk entries were {resumed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
