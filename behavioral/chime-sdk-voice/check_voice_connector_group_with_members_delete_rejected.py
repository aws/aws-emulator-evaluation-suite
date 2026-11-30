"""voice-connector-group-with-members-delete-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "voice-connector-group-with-members-delete-rejected"
GROUP = "voice-connector-groups"
SERVICES = ["chime-sdk-voice"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_visible(read, what: str, budget_s: float = 120.0):
    """Re-read until ``read()`` stops answering NotFoundException (new connectors appear late)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still answered NotFoundException after {budget_s:.0f}s")
        time.sleep(2)


def _until_gone(read, what: str, budget_s: float = 120.0) -> str:
    """Re-read until ``read()`` answers NotFoundException; returns that message."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _group_items_converge(voice, group_id: str, want: list, budget_s: float = 120.0) -> list:
    """Re-read the group's connector ids until they equal ``want`` (an update answers 202)."""
    deadline = time.monotonic() + budget_s
    while True:
        group = voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)
        ids = [i["VoiceConnectorId"] for i in group["VoiceConnectorGroup"]["VoiceConnectorItems"]]
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _empty_and_delete_group(voice, group_id: str, name: str) -> None:
    """A group that still lists a connector refuses deletion, so it is emptied first."""
    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=name, VoiceConnectorItems=[])
    _group_items_converge(voice, group_id, [])
    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Voice Connector group that still lists a connector cannot be deleted; once emptied,
    the same delete succeeds, the group reads as not found and the connector is untouched.
    """
    voice = ctx.client("chime-sdk-voice")
    vc_name = ctx.unique_name("sim2real-behav-vcm-")
    group_name = ctx.unique_name("sim2real-behav-grm-")

    vc_id = voice.create_voice_connector(
        Name=vc_name, AwsRegion=ctx.region, RequireEncryption=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VoiceConnector"]["VoiceConnectorId"]
    ctx.on_cleanup(_teardown(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id),
                             "NotFoundException"))
    _until_visible(lambda: voice.get_voice_connector(VoiceConnectorId=vc_id), "the new connector")

    group_id = voice.create_voice_connector_group(
        Name=group_name, VoiceConnectorItems=[{"VoiceConnectorId": vc_id, "Priority": 3}],
    )["VoiceConnectorGroup"]["VoiceConnectorGroupId"]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_group(voice, group_id, group_name),
                             "NotFoundException"))
    _until_visible(lambda: voice.get_voice_connector_group(VoiceConnectorGroupId=group_id),
                   "the new group")
    members = _group_items_converge(voice, group_id, [vc_id])
    assert members == [vc_id], f"the group lists {len(members)} connector(s), expected its one"

    got = _refusal(lambda: voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id))
    want = ("BadRequestException",
            f"Cannot delete VoiceConnectorGroup '{group_id}' with associated voice connectors.")
    assert got == want, f"deleting a non-empty group answered {got!r}, expected {want!r}"

    kept = voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)["VoiceConnectorGroup"]
    priorities = [i["Priority"] for i in kept["VoiceConnectorItems"]]
    assert kept["Name"] == group_name and priorities == [3], (
        f"the refused delete left the group named {kept['Name']!r} with priorities {priorities!r}")

    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=group_name, VoiceConnectorItems=[])
    remaining = _group_items_converge(voice, group_id, [])
    assert remaining == [], f"the group still lists {len(remaining)} connector(s) after emptying"

    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)
    gone = _until_gone(lambda: voice.get_voice_connector_group(VoiceConnectorGroupId=group_id),
                       "the group")
    assert gone == f"Could not find VoiceConnectorGroup for Id: '{group_id}'", (
        f"the deleted group answered NotFoundException with {gone!r}")

    survivor = voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]
    assert survivor["Name"] == vc_name, (
        f"deleting the group changed its former member's name to {survivor['Name']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
