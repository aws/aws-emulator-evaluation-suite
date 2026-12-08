"""voice-connector-logging-configuration-reads-back-each-put."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "voice-connector-logging-configuration-reads-back-each-put"
GROUP = "voice-connectors"
SERVICES = ["chime-sdk-voice"]

_ID = re.compile(r"^([a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")


def _gone_ok(undo):
    """Run ``undo``; NotFoundException means the connector is already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _drop_service_log_groups(logs, vc_id: str):
    """Teardown: delete any log group the service made for this connector's SIP or media logs."""

    def undo() -> None:
        for prefix in ("/aws/ChimeVoiceConnectorSipMessages/", "/aws/ChimeVoiceConnectorLogs/"):
            name = prefix + vc_id
            found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
            if any(g["logGroupName"] == name for g in found):
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise

    return undo


def _config(voice, vc_id: str) -> tuple:
    """(EnableSIPLogs, EnableMediaMetricLogs) as GetVoiceConnectorLoggingConfiguration reads them."""
    cfg = voice.get_voice_connector_logging_configuration(VoiceConnectorId=vc_id)["LoggingConfiguration"]
    return cfg.get("EnableSIPLogs"), cfg.get("EnableMediaMetricLogs")


def _config_until(voice, vc_id: str, want: tuple, budget_s: float) -> None:
    """Re-read the logging configuration until it equals ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _config(voice, vc_id)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"logging configuration read {got!r} (SIP, media) after {budget_s:.0f}s, expected {want!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new connector reads SIP and media-metric logging as off, and each
    PutVoiceConnectorLoggingConfiguration is what the next GetVoiceConnectorLoggingConfiguration returns.
    """
    voice = ctx.client("chime-sdk-voice")
    logs = ctx.client("logs")
    left = ctx.time_left()
    budget = max(30.0, min(120.0, (left if left is not None else 600.0) / 6))

    vc = voice.create_voice_connector(
        Name=ctx.unique_name("logging-"), AwsRegion=ctx.region, RequireEncryption=True,
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["VoiceConnector"]
    vc_id = vc["VoiceConnectorId"]
    ctx.on_cleanup(_drop_service_log_groups(logs, vc_id))
    ctx.on_cleanup(_gone_ok(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id)))
    assert _ID.match(vc_id), f"CreateVoiceConnector returned an id of unexpected shape: {vc_id!r}"

    deadline = time.monotonic() + budget
    while True:
        try:
            voice.get_voice_connector(VoiceConnectorId=vc_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)

    fresh = _config(voice, vc_id)
    assert fresh == (False, False), f"a new connector reads logging (SIP, media) as {fresh!r}, expected both off"

    for sip, media in ((True, False), (False, True), (False, False)):
        out = voice.put_voice_connector_logging_configuration(
            VoiceConnectorId=vc_id,
            LoggingConfiguration={"EnableSIPLogs": sip, "EnableMediaMetricLogs": media},
        )["LoggingConfiguration"]
        echoed = (out.get("EnableSIPLogs"), out.get("EnableMediaMetricLogs"))
        assert echoed == (sip, media), f"put of {(sip, media)!r} answered {echoed!r}"
        _config_until(voice, vc_id, (sip, media), budget)

    still = voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]
    assert still["RequireEncryption"] is True, (
        "changing the logging configuration changed the connector's RequireEncryption"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
