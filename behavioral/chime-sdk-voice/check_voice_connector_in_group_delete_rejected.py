"""voice-connector-in-group-delete-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "voice-connector-in-group-delete-rejected"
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
    """A Voice Connector that a group still lists cannot be deleted; once the group drops it,
    the same delete succeeds and the connector reads as not found.
    """
    voice = ctx.client("chime-sdk-voice")
    vc_name = ctx.unique_name("sim2real-behav-vcg-")
    group_name = ctx.unique_name("sim2real-behav-grp-")

    vc = voice.create_voice_connector(
        Name=vc_name, AwsRegion=ctx.region, RequireEncryption=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VoiceConnector"]
    vc_id = vc["VoiceConnectorId"]
    ctx.on_cleanup(_teardown(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id),
                             "NotFoundException"))
    _until_visible(lambda: voice.get_voice_connector(VoiceConnectorId=vc_id), "the new connector")

    group = voice.create_voice_connector_group(
        Name=group_name, VoiceConnectorItems=[{"VoiceConnectorId": vc_id, "Priority": 1}],
    )["VoiceConnectorGroup"]
    group_id = group["VoiceConnectorGroupId"]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_group(voice, group_id, group_name),
                             "NotFoundException"))
    listed = _until_visible(
        lambda: voice.get_voice_connector_group(VoiceConnectorGroupId=group_id),
        "the new group")["VoiceConnectorGroup"]["VoiceConnectorItems"]
    assert [i["VoiceConnectorId"] for i in listed] == [vc_id], (
        f"the group lists {len(listed)} connector(s), expected exactly the one it was created with")

    got = _refusal(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id))
    want = ("BadRequestException",
            f"Could not delete VoiceConnector '{vc_id}' with associated VoiceConnectorGroups")
    assert got == want, f"deleting a grouped connector answered {got!r}, expected {want!r}"

    kept = voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]
    assert kept["Name"] == vc_name, f"the refused delete left a connector named {kept['Name']!r}"

    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=group_name, VoiceConnectorItems=[])
    items = _group_items_converge(voice, group_id, [])
    assert items == [], f"the group still lists {len(items)} connector(s) after being emptied"

    voice.delete_voice_connector(VoiceConnectorId=vc_id)
    gone = _until_gone(lambda: voice.get_voice_connector(VoiceConnectorId=vc_id), "the connector")
    assert gone == f"Could not find VoiceConnector with Id '{vc_id}'", (
        f"the deleted connector answered NotFoundException with {gone!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
