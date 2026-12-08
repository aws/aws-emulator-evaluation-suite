"""group-update-with-unknown-connector-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-update-with-unknown-connector-rejected"
GROUP = "voice-connector-groups"
SERVICES = ["chime-sdk-voice"]

_ID_FORM = re.compile(
    r"[a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _wait_s(ctx, cap: float = 150.0) -> float:
    """A wait bound inside the check's remaining time, never below a 10 s floor."""
    left = ctx.time_left()
    return max(10.0, min(cap, (cap if left is None else left) - 30.0))


def _shaped(value: str, label: str) -> str:
    """``value`` when it has the id form AWS mints: 21-22 lowercase alphanumerics or a UUID."""
    assert isinstance(value, str) and _ID_FORM.fullmatch(value), (
        f"{label} has neither id form (a {type(value).__name__} of length {len(str(value))})")
    return value


def _refusal_of(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted update raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused, but it answered {answer!r}")


def _until_readable(ctx, read, label: str):
    """``read()``'s answer once it no longer answers NotFoundException."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} was never readable")
        time.sleep(2)


def _state_now(voice, group_id: str) -> tuple:
    """``(name, [member ids])`` of the group on one read."""
    grp = voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)["VoiceConnectorGroup"]
    return grp["Name"], [i["VoiceConnectorId"] for i in grp["VoiceConnectorItems"]]


def _group_state(ctx, voice, group_id: str, want: tuple, seen: list | None = None) -> tuple:
    """``(name, [member ids])`` of the group, re-read until it equals ``want`` or time runs out;
    each read is appended to ``seen`` when given."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        state = _state_now(voice, group_id)
        if seen is not None:
            seen.append(state)
        if state == want or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _clear_and_delete(ctx, voice, group_id: str, name: str) -> None:
    """Members are removed first: a group holding a connector refuses deletion."""
    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=name, VoiceConnectorItems=[])
    _group_state(ctx, voice, group_id, (name, []))
    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; anything but the listed not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group update naming a well-formed Voice Connector id that does not exist is refused and
    never takes effect; an update naming a real connector succeeds and is what the group keeps.
    """
    voice = ctx.client("chime-sdk-voice")
    vc_id = voice.create_voice_connector(
        Name=ctx.unique_name("sim2real-behav-vgx-"), AwsRegion=ctx.region,
        RequireEncryption=True, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VoiceConnector"]["VoiceConnectorId"]
    _shaped(vc_id, "the new Voice Connector's id")
    ctx.on_cleanup(_teardown(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id),
                             "NotFoundException"))
    _until_readable(ctx, lambda: voice.get_voice_connector(VoiceConnectorId=vc_id),
                    "the new Voice Connector")

    name = ctx.unique_name("sim2real-behav-vgy-")
    group_id = voice.create_voice_connector_group(
        Name=name, VoiceConnectorItems=[])["VoiceConnectorGroup"]["VoiceConnectorGroupId"]
    _shaped(group_id, "the new group's id")
    ctx.on_cleanup(_teardown(lambda: _clear_and_delete(ctx, voice, group_id, name),
                             "NotFoundException"))
    _until_readable(ctx, lambda: voice.get_voice_connector_group(VoiceConnectorGroupId=group_id),
                    "the new group")

    # A UUID matches the model's connector id pattern; no connector was ever created with it.
    unknown = str(uuid.uuid4())
    renamed = f"{name}-x"
    got = _refusal_of(lambda: voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=renamed,
        VoiceConnectorItems=[{"VoiceConnectorId": unknown, "Priority": 1}]))
    want = ("NotFoundException", "Unable to find the requested identifier")
    assert got == want, f"an update naming an unknown connector answered {got!r}, expected {want!r}"

    unchanged = _state_now(voice, group_id)
    assert unchanged == (name, []), (
        f"right after the refused update the group reads name {unchanged[0]!r} with "
        f"{len(unchanged[1])} member(s)")

    # The accepted update carries a different name from the refused one and settles after it;
    # neither the polls up to it nor a read after it may ever show the refused name or member.
    accepted = f"{name}-ok"
    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=accepted,
        VoiceConnectorItems=[{"VoiceConnectorId": vc_id, "Priority": 1}])
    ctx.on_cleanup(_teardown(lambda: _clear_and_delete(ctx, voice, group_id, accepted),
                             "NotFoundException"))
    seen: list = []
    updated = _group_state(ctx, voice, group_id, (accepted, [vc_id]), seen)
    assert updated == (accepted, [vc_id]), (
        f"the valid update reads back name {updated[0]!r} with {len(updated[1])} member(s), "
        f"own connector listed: {vc_id in updated[1]}")
    final = _state_now(voice, group_id)
    assert final == (accepted, [vc_id]), (
        f"a read after the valid update shows name {final[0]!r} with {len(final[1])} member(s)")
    leaked = [st for st in seen if st[0] == renamed or unknown in st[1]]
    assert not leaked, f"{len(leaked)} of {len(seen)} reads showed the refused update's values"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
