"""termination-credentials-list-follows-put-and-delete."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "termination-credentials-list-follows-put-and-delete"
GROUP = "voice-connector-termination"
SERVICES = ["chime-sdk-voice"]


def _wait_found(read, what: str, budget_s: float = 120.0):
    """Repeat ``read()`` while it answers NotFoundException; a new connector shows up late."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was not readable within {budget_s:.0f}s")
        time.sleep(2)


def _usernames_settle(voice, vc_id: str, want: set, budget_s: float = 120.0) -> set:
    """The connector's listed SIP usernames, re-read until they equal ``want`` or time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        names = set(voice.list_voice_connector_termination_credentials(
            VoiceConnectorId=vc_id)["Usernames"])
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(2)


def _missing_termination(voice, vc_id: str, budget_s: float = 120.0) -> tuple[str, str]:
    """``(code, message)`` once GetVoiceConnectorTermination stops returning a configuration."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            voice.get_voice_connector_termination(VoiceConnectorId=vc_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"termination was still configured {budget_s:.0f}s after delete")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``, treating only the listed codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SIP termination credentials list by username only: the list holds exactly the users put,
    drops the one deleted, and termination itself reads as gone after its delete.
    """
    voice = ctx.client("chime-sdk-voice")
    vc_id = voice.create_voice_connector(
        Name=ctx.unique_name("sim2real-behav-term-"), AwsRegion=ctx.region,
        RequireEncryption=True, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VoiceConnector"]["VoiceConnectorId"]
    ctx.on_cleanup(_teardown(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id),
                             "NotFoundException"))
    _wait_found(lambda: voice.get_voice_connector(VoiceConnectorId=vc_id), "the new connector")

    # Disabled termination: no outbound call can be placed through this connector.
    voice.put_voice_connector_termination(
        VoiceConnectorId=vc_id,
        Termination={"CallingRegions": ["US"], "CidrAllowedList": ["198.51.100.10/32"],
                     "CpsLimit": 1, "Disabled": True},
    )
    ctx.on_cleanup(_teardown(lambda: voice.delete_voice_connector_termination(
        VoiceConnectorId=vc_id), "NotFoundException"))
    term = _wait_found(lambda: voice.get_voice_connector_termination(VoiceConnectorId=vc_id),
                       "the termination settings")["Termination"]
    stored = (term["CallingRegions"], term["CidrAllowedList"], term["CpsLimit"], term["Disabled"])
    assert stored == (["US"], ["198.51.100.10/32"], 1, True), (
        f"termination read back as {stored!r}")

    alice = ctx.unique_name("sim2realsipa")
    bob = ctx.unique_name("sim2realsipb")
    voice.put_voice_connector_termination_credentials(
        VoiceConnectorId=vc_id,
        Credentials=[{"Username": alice, "Password": secrets.token_hex(12)},
                     {"Username": bob, "Password": secrets.token_hex(12)}],
    )
    listed = _usernames_settle(voice, vc_id, {alice, bob})
    assert listed == {alice, bob}, (
        f"after putting two users the list holds {len(listed)} username(s); "
        f"first user listed: {alice in listed}, second: {bob in listed}")

    voice.delete_voice_connector_termination_credentials(VoiceConnectorId=vc_id, Usernames=[alice])
    left = _usernames_settle(voice, vc_id, {bob})
    assert left == {bob}, (
        f"after deleting one user the list holds {len(left)} username(s); "
        f"deleted user still listed: {alice in left}, kept user listed: {bob in left}")

    voice.delete_voice_connector_termination(VoiceConnectorId=vc_id)
    got = _missing_termination(voice, vc_id)
    want = ("NotFoundException", f"Could not find Termination for VoiceConnector {vc_id}")
    assert got == want, f"reading deleted termination answered {got!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
