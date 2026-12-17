"""send-bulk-email-tracking-override-leaves-configuration-set-engagement-setting."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-tracking-override-leaves-configuration-set-engagement-setting"
GROUP = "sending"
SERVICES = ["sesv2"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SINK = "success@simulator.amazonses.com"
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)
_OFF = {"Tracking": {"OpenTrackingEnabled": "DISABLED", "ClickTrackingEnabled": "DISABLED"}}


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


def _undo(delete, **key):
    def run_undo() -> None:
        try:
            delete(**key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _settings(sesv2, config_set: str) -> dict:
    """The configuration set's stored tracking, sending, reputation and VDM settings."""
    got = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    kept = ("TrackingOptions", "SendingOptions", "ReputationOptions", "VdmOptions")
    return {k: got.get(k) for k in kept}


def _well_formed(ids: list[str]) -> bool:
    return all(_MESSAGE_ID.fullmatch(i) for i in ids)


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
    """A SendBulkEmail tracking override sends every entry with its own MessageId and leaves the
    configuration set's stored tracking, sending, reputation and VDM settings unchanged, as do a
    plain send and a BadRequestException refusal of an override value outside FeatureStatus.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/configuration-overrides.html
    """
    sesv2 = ctx.client("sesv2")
    apex = _verified_apex(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-bulk-').lower()}@{apex}"
    mark = [{"Key": "sim2real", "Value": CHECK}]

    config_set = ctx.unique_name("sim2real-bulk-cs-")
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set,
        TrackingOptions={"CustomRedirectDomain": apex, "HttpsPolicy": "OPTIONAL"},
        SendingOptions={"SendingEnabled": True},
        ReputationOptions={"ReputationMetricsEnabled": True},
        VdmOptions={"DashboardOptions": {"EngagementMetrics": "ENABLED"}},
        Tags=mark,
    )
    ctx.on_cleanup(_undo(sesv2.delete_configuration_set, ConfigurationSetName=config_set))
    stored = _settings(sesv2, config_set)
    seen = (
        stored["TrackingOptions"],
        stored["SendingOptions"],
        stored["ReputationOptions"]["ReputationMetricsEnabled"],
        stored["VdmOptions"],
    )
    want_stored = (
        {"CustomRedirectDomain": apex, "HttpsPolicy": "OPTIONAL"},
        {"SendingEnabled": True},
        True,
        {"DashboardOptions": {"EngagementMetrics": "ENABLED"}},
    )
    assert seen == want_stored, f"the configuration set stored {seen!r}, expected {want_stored!r}"

    template = ctx.unique_name("sim2real-bulk-tpl-")
    sesv2.create_email_template(
        TemplateName=template,
        TemplateContent={"Subject": "Hello {{who}}", "Text": "Notice for {{who}}."},
        Tags=mark,
    )
    ctx.on_cleanup(_undo(sesv2.delete_email_template, TemplateName=template))

    default = {"Template": {"TemplateName": template, "TemplateData": '{"who":"team"}'}}

    def _entries(who: list[str]) -> list:
        return [
            {
                "Destination": {"ToAddresses": [_SINK]},
                "ReplacementEmailContent": {
                    "ReplacementTemplate": {"ReplacementTemplateData": f'{{"who":"{w}"}}'}
                },
            }
            for w in who
        ]

    overridden = sesv2.send_bulk_email(
        FromEmailAddress=sender,
        ConfigurationSetName=config_set,
        DefaultContent=default,
        BulkEmailEntries=_entries(["ana", "ben"]),
        ConfigurationOverrides=_OFF,
    )["BulkEmailEntryResults"]
    states = [r["Status"] for r in overridden]
    assert states == ["SUCCESS", "SUCCESS"], f"entries sent with the override answered {states!r}"
    ids = [r["MessageId"] for r in overridden]
    assert len(set(ids)) == 2 and _well_formed(ids), (
        f"the two overridden entries got {len(set(ids))} distinct MessageId(s), well-formed: "
        f"{[bool(_MESSAGE_ID.fullmatch(i)) for i in ids]!r}; expected 2, all well-formed"
    )

    after = _settings(sesv2, config_set)
    assert after == stored, (
        f"after an override send the configuration set reads {after!r}, expected it unchanged "
        f"at {stored!r}"
    )

    plain = sesv2.send_bulk_email(
        FromEmailAddress=sender,
        ConfigurationSetName=config_set,
        DefaultContent=default,
        BulkEmailEntries=_entries(["cy"]),
    )["BulkEmailEntryResults"]
    assert [r["Status"] for r in plain] == ["SUCCESS"], (
        f"a send without an override answered {[r['Status'] for r in plain]!r}"
    )
    plain_id = plain[0]["MessageId"]
    assert _well_formed([plain_id]) and plain_id not in ids, (
        f"the plain send's MessageId is well-formed: {bool(_MESSAGE_ID.fullmatch(plain_id))}, "
        f"distinct from the overridden ones: {plain_id not in ids}; expected both"
    )

    # The bad enum value must reach the service, not the client's own validation.
    loose = ctx.client("sesv2", config=Config(parameter_validation=False))
    bad = {"Tracking": {"OpenTrackingEnabled": "SOMETIMES"}}
    got = _refusal(
        lambda: loose.send_bulk_email(
            FromEmailAddress=sender,
            ConfigurationSetName=config_set,
            DefaultContent=default,
            BulkEmailEntries=[{"Destination": {"ToAddresses": [_SINK]}}],
            ConfigurationOverrides=bad,
        )
    )
    want = (
        "BadRequestException",
        "1 validation error detected: Value at 'configurationOverrides.tracking.openTrackingEnabled' "
        "failed to satisfy constraint: Member must satisfy enum value set: [ENABLED, DISABLED]",
    )
    assert got == want, f"an override value outside FeatureStatus answered {got!r}, expected {want!r}"
    final = _settings(sesv2, config_set)
    assert final == stored, (
        f"after the refused send the configuration set reads {final!r}, expected {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
