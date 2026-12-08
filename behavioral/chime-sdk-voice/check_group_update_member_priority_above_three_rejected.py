"""group-update-member-priority-above-three-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-update-member-priority-above-three-rejected"
GROUP = "voice-connector-groups"
SERVICES = ["chime-sdk-voice"]

_ID_FORM = re.compile(
    r"[a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _wait_s(ctx, cap: float = 150.0) -> float:
    """A wait bound inside the check's remaining time, never below a 10 s floor."""
    left = ctx.time_left()
    return max(10.0, min(cap, (cap if left is None else left) - 30.0))


def _minted(value: str, label: str) -> str:
    """``value`` once it matches the documented id form: 21-22 lowercase alphanumerics or a UUID."""
    assert isinstance(value, str) and _ID_FORM.fullmatch(value), (
        f"{label} came back as a {type(value).__name__} of length {len(str(value))}, "
        "not 21-22 lowercase alphanumerics or a UUID")
    return value


def _refusal_template(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises, every number in the message masked so
    the bound itself is not pinned; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], re.sub(r"\d+", "<n>", error["Message"])
    raise AssertionError(f"the update should have been refused, but it answered {answer!r}")


def _visible(ctx, read, label: str):
    """``read()``'s answer once it stops answering NotFoundException."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} did not become readable")
        time.sleep(2)


def _read_priorities(voice, group_id: str) -> list:
    """The members' priorities on one read of the group."""
    grp = voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)["VoiceConnectorGroup"]
    return [i["Priority"] for i in grp["VoiceConnectorItems"]]


def _priorities(ctx, voice, group_id: str, want: list, seen: list | None = None) -> list:
    """The members' priorities, re-read until they equal ``want`` or the wait ends; every read
    is appended to ``seen`` when given."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        got = _read_priorities(voice, group_id)
        if seen is not None:
            seen.append(got)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _drain_and_delete(ctx, voice, group_id: str, name: str) -> None:
    """A group still holding a connector refuses deletion, so it is emptied first."""
    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=name, VoiceConnectorItems=[])
    _priorities(ctx, voice, group_id, [])
    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``, raising on anything but the named not-found codes."""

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
    """A group member's priority is bounded at 3 on update: priority 4 is refused and never
    takes effect, while priority 3, the bound itself, is accepted and read back.
    """
    voice = ctx.client("chime-sdk-voice")
    vc_id = voice.create_voice_connector(
        Name=ctx.unique_name("sim2real-behav-vgp-"), AwsRegion=ctx.region,
        RequireEncryption=True, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VoiceConnector"]["VoiceConnectorId"]
    _minted(vc_id, "the new Voice Connector's id")
    ctx.on_cleanup(_teardown(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id),
                             "NotFoundException"))
    _visible(ctx, lambda: voice.get_voice_connector(VoiceConnectorId=vc_id),
             "the new Voice Connector")

    name = ctx.unique_name("sim2real-behav-vgq-")
    group_id = voice.create_voice_connector_group(
        Name=name, VoiceConnectorItems=[{"VoiceConnectorId": vc_id, "Priority": 1}],
    )["VoiceConnectorGroup"]["VoiceConnectorGroupId"]
    _minted(group_id, "the new group's id")
    ctx.on_cleanup(_teardown(lambda: _drain_and_delete(ctx, voice, group_id, name),
                             "NotFoundException"))
    _visible(ctx, lambda: voice.get_voice_connector_group(VoiceConnectorGroupId=group_id),
             "the new group")
    start = _priorities(ctx, voice, group_id, [1])
    assert start == [1], f"the new group's member priorities read {start!r}"

    got = _refusal_template(lambda: voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=name,
        VoiceConnectorItems=[{"VoiceConnectorId": vc_id, "Priority": 4}]))
    want = ("BadRequestException", "VoiceConnectorItems priorities should be between <n> and <n>")
    assert got == want, f"an update to priority 4 answered {got!r}, expected {want!r}"

    held = _read_priorities(voice, group_id)
    assert held == [1], f"right after the refused update the member priorities read {held!r}"

    # The accepted update settles after the refused one; neither the polls up to it nor a
    # read after it may ever show priority 4.
    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=name,
        VoiceConnectorItems=[{"VoiceConnectorId": vc_id, "Priority": 3}])
    seen: list = []
    moved = _priorities(ctx, voice, group_id, [3], seen)
    assert moved == [3], f"after an update to priority 3 the member priorities read {moved!r}"
    after = _read_priorities(voice, group_id)
    assert after == [3], f"a read after the accepted update shows priorities {after!r}"
    assert all(4 not in got for got in seen), (
        f"the refused priority 4 showed up on a read: {seen!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
