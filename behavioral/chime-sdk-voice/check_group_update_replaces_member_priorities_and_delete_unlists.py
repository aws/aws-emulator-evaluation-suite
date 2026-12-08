"""group-update-replaces-member-priorities-and-delete-unlists."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-update-replaces-member-priorities-and-delete-unlists"
GROUP = "voice-connector-groups"
SERVICES = ["chime-sdk-voice"]

_ID_FORM = re.compile(
    r"[a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _wait_s(ctx, cap: float = 150.0) -> float:
    """A wait bound inside the check's remaining time, never below a 10 s floor."""
    left = ctx.time_left()
    return max(10.0, min(cap, (cap if left is None else left) - 30.0))


def _id_form(value: str, label: str) -> str:
    """``value`` when it has the minted id form: 21-22 lowercase alphanumerics or a UUID."""
    assert isinstance(value, str) and _ID_FORM.fullmatch(value), (
        f"{label} is a {type(value).__name__} of length {len(str(value))}, not 21-22 lowercase "
        "alphanumerics or a UUID")
    return value


def _fail_with(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        answered = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _readable(ctx, read, label: str):
    """``read()``'s answer once it stops answering NotFoundException; new resources show up late."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still answered NotFoundException at the deadline")
        time.sleep(2)


def _members(ctx, voice, group_id: str, want: dict) -> tuple[str, dict]:
    """``(name, {connector id: priority})`` of the group, re-read until the members equal ``want``."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        grp = voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)["VoiceConnectorGroup"]
        seen = {i["VoiceConnectorId"]: i["Priority"] for i in grp["VoiceConnectorItems"]}
        if seen == want or time.monotonic() > deadline:
            return grp["Name"], seen
        time.sleep(2)


def _listed_groups(voice) -> dict:
    """Every Voice Connector group the account lists, ``{id: name}``, across all pages."""
    found, token = {}, None
    while True:
        page = voice.list_voice_connector_groups(**({"NextToken": token} if token else {}))
        for grp in page["VoiceConnectorGroups"]:
            found[grp["VoiceConnectorGroupId"]] = grp["Name"]
        token = page.get("NextToken")
        if not token:
            return found


def _gone_message(ctx, voice, group_id: str) -> str:
    """The NotFoundException message a deleted group's read answers once the delete is visible."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        try:
            voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            return exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError("the deleted group was still readable at the deadline")
        time.sleep(2)


def _emptied_then_deleted(ctx, voice, group_id: str, name: str) -> None:
    """A group holding connectors refuses deletion, so its members are removed first."""
    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=name, VoiceConnectorItems=[])
    _members(ctx, voice, group_id, {})
    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)


def _teardown(undo, *not_found: str):
    """Cleanup running ``undo()``; only the listed codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateVoiceConnectorGroup replaces the whole member list and its priorities, dropping a
    member it omits, and renames the group in the listing; once emptied and deleted the group
    leaves the listing and an update of it is refused as not found.
    """
    voice = ctx.client("chime-sdk-voice")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    connectors = []
    for prefix in ("sim2real-behav-vga-", "sim2real-behav-vgb-"):
        vc_id = voice.create_voice_connector(
            Name=ctx.unique_name(prefix), AwsRegion=ctx.region, RequireEncryption=True, Tags=tag,
        )["VoiceConnector"]["VoiceConnectorId"]
        _id_form(vc_id, "a new Voice Connector's id")
        ctx.on_cleanup(_teardown(lambda v=vc_id: voice.delete_voice_connector(VoiceConnectorId=v),
                                 "NotFoundException"))
        connectors.append(vc_id)
    first, second = connectors
    for vc_id in connectors:
        _readable(ctx, lambda v=vc_id: voice.get_voice_connector(VoiceConnectorId=v),
                  "a new Voice Connector")

    name = ctx.unique_name("sim2real-behav-vgu-")
    group_id = voice.create_voice_connector_group(
        Name=name, VoiceConnectorItems=[{"VoiceConnectorId": first, "Priority": 1}],
    )["VoiceConnectorGroup"]["VoiceConnectorGroupId"]
    _id_form(group_id, "the new group's id")
    ctx.on_cleanup(_teardown(lambda: _emptied_then_deleted(ctx, voice, group_id, name),
                             "NotFoundException"))
    _readable(ctx, lambda: voice.get_voice_connector_group(VoiceConnectorGroupId=group_id),
              "the new group")
    _, before = _members(ctx, voice, group_id, {first: 1})
    assert before == {first: 1}, f"the new group holds priorities {sorted(before.values())!r}"

    renamed = f"{name}-v2"
    echoed = voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=renamed,
        VoiceConnectorItems=[{"VoiceConnectorId": second, "Priority": 1},
                             {"VoiceConnectorId": first, "Priority": 3}],
    )["VoiceConnectorGroup"]
    assert echoed["VoiceConnectorGroupId"] == group_id and echoed["Name"] == renamed, (
        f"the update echoed name {echoed['Name']!r} and a matching id: "
        f"{echoed['VoiceConnectorGroupId'] == group_id}")

    read_name, after = _members(ctx, voice, group_id, {first: 3, second: 1})
    assert after == {first: 3, second: 1}, (
        f"after the update the first connector has priority {after.get(first)!r} and the "
        f"second {after.get(second)!r}; {len(after)} member(s), expected 2 at priorities 3 and 1")
    assert read_name == renamed, f"the group reads back named {read_name!r}, not {renamed!r}"

    listed = _listed_groups(voice)
    assert listed.get(group_id) == renamed, (
        f"ListVoiceConnectorGroups shows the group as {listed.get(group_id)!r}, not {renamed!r}")

    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=renamed,
        VoiceConnectorItems=[{"VoiceConnectorId": second, "Priority": 2}])
    _, narrowed = _members(ctx, voice, group_id, {second: 2})
    assert narrowed == {second: 2}, (
        f"after an update naming only the second connector the group holds {len(narrowed)} "
        f"member(s); first still present: {first in narrowed}, second's priority "
        f"{narrowed.get(second)!r}, expected 2")

    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=renamed, VoiceConnectorItems=[])
    _, emptied = _members(ctx, voice, group_id, {})
    assert emptied == {}, f"the emptied group still holds {len(emptied)} member(s)"

    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)
    gone = _gone_message(ctx, voice, group_id).replace(group_id, "<group-id>")
    assert gone == "Could not find VoiceConnectorGroup for Id: '<group-id>'", (
        f"reading the deleted group answered NotFoundException with {gone!r} (its id masked)")
    assert group_id not in _listed_groups(voice), "the deleted group is still listed"

    code, message = _fail_with(lambda: voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=renamed, VoiceConnectorItems=[]))
    got = (code, message.replace(group_id, "<group-id>"))
    want = ("NotFoundException", "Could not find VoiceConnectorGroup for Id '<group-id>'")
    assert got == want, (
        f"updating the deleted group answered {got!r} (its id masked), expected {want!r}")

    for vc_id in connectors:
        kept = voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]
        assert kept["RequireEncryption"] is True, (
            f"deleting the group left a former member with RequireEncryption "
            f"{kept['RequireEncryption']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
