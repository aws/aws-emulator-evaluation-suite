"""termination-put-malformed-cidr-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "termination-put-malformed-cidr-rejected"
GROUP = "voice-connector-termination"
SERVICES = ["chime-sdk-voice"]

_STORED = ["192.0.2.0/30"]
_MALFORMED = ["192.0.2.300/32"]
_NEIGHBOUR = ["192.0.2.200/32"]
_ID_FORM = re.compile(
    r"[a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _wait_s(ctx, cap: float = 150.0) -> float:
    """A wait bound inside the check's remaining time, never below a 10 s floor."""
    left = ctx.time_left()
    return max(10.0, min(cap, (cap if left is None else left) - 30.0))


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the put was expected to be refused, but it answered {answer!r}")


def _connector_ready(ctx, voice, vc_id: str) -> None:
    """Re-read a new connector until it stops answering NotFoundException."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        try:
            voice.get_voice_connector(VoiceConnectorId=vc_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError("the new Voice Connector never became readable")
        time.sleep(2)


def _cidrs_settle(ctx, voice, vc_id: str, want: list) -> list:
    """The stored allowed CIDR list, re-read until it equals ``want`` or the wait runs out."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        try:
            got = voice.get_voice_connector_termination(
                VoiceConnectorId=vc_id)["Termination"]["CidrAllowedList"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            got = None
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """Cleanup running ``undo()``; a failure other than the listed not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _termination(cidrs: list) -> dict:
    return {"CallingRegions": ["US"], "CidrAllowedList": cidrs, "CpsLimit": 1, "Disabled": True}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A termination put whose allowed host list holds an out-of-range IPv4 octet is refused and
    leaves the stored list as it was; the same put with a valid /32 is accepted and read back.
    """
    voice = ctx.client("chime-sdk-voice")
    vc_id = voice.create_voice_connector(
        Name=ctx.unique_name("sim2real-behav-vcidr-"), AwsRegion=ctx.region,
        RequireEncryption=True, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VoiceConnector"]["VoiceConnectorId"]
    assert isinstance(vc_id, str) and _ID_FORM.fullmatch(vc_id), (
        f"the new Voice Connector's id is a {type(vc_id).__name__} of length {len(str(vc_id))}, "
        "not 21-22 lowercase alphanumerics or a UUID")
    ctx.on_cleanup(_teardown(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id),
                             "NotFoundException"))
    _connector_ready(ctx, voice, vc_id)

    voice.put_voice_connector_termination(VoiceConnectorId=vc_id, Termination=_termination(_STORED))
    ctx.on_cleanup(_teardown(
        lambda: voice.delete_voice_connector_termination(VoiceConnectorId=vc_id),
        "NotFoundException"))
    stored = _cidrs_settle(ctx, voice, vc_id, _STORED)
    assert stored == _STORED, f"the first termination put reads back as {stored!r}"

    got = _refused(lambda: voice.put_voice_connector_termination(
        VoiceConnectorId=vc_id, Termination=_termination(_MALFORMED)))
    want = ("BadRequestException", f"Invalid CIDR address: {_MALFORMED[0]}")
    assert got == want, f"a put with CIDR {_MALFORMED[0]!r} answered {got!r}, expected {want!r}"

    kept = _cidrs_settle(ctx, voice, vc_id, _STORED)
    assert kept == _STORED, f"after the refused put the allowed host list reads {kept!r}"

    echoed = voice.put_voice_connector_termination(
        VoiceConnectorId=vc_id, Termination=_termination(_NEIGHBOUR))["Termination"]
    assert echoed["CidrAllowedList"] == _NEIGHBOUR, (
        f"the valid put echoed the allowed host list {echoed['CidrAllowedList']!r}")
    now = _cidrs_settle(ctx, voice, vc_id, _NEIGHBOUR)
    assert now == _NEIGHBOUR, f"after the valid put the allowed host list reads {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
