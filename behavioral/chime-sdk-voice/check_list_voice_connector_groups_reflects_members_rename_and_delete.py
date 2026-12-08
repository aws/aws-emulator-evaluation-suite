"""list-voice-connector-groups-reflects-members-rename-and-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-voice-connector-groups-reflects-members-rename-and-delete"
GROUP = "voice-connector-groups"
SERVICES = ["chime-sdk-voice"]

_VC_ID = re.compile(r"^([a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
_GROUP_ID = re.compile(r"^[a-z0-9-]+$")


def _gone_ok(undo):
    """Run ``undo``; NotFoundException means the resource is already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _groups(voice) -> dict:
    """Every group ListVoiceConnectorGroups returns across its pages, keyed by group id."""
    seen: dict = {}
    token = None
    for _ in range(40):
        kwargs = {"MaxResults": 2}
        if token:
            kwargs["NextToken"] = token
        page = voice.list_voice_connector_groups(**kwargs)
        for g in page["VoiceConnectorGroups"]:
            seen[g["VoiceConnectorGroupId"]] = g
        token = page.get("NextToken")
        if not token:
            return seen
    raise AssertionError("ListVoiceConnectorGroups kept returning NextToken after 40 pages")


def _groups_until(voice, ready, what: str, budget_s: float) -> dict:
    """Re-list groups until ``ready(groups)`` holds; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _groups(voice)
        if ready(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {budget_s:.0f}s")
        time.sleep(2)


def _empty_then_delete(voice, group_id: str, name: str):
    """Teardown: empty the group, delete it, and accept it as gone only once the listing drops it."""

    def undo() -> None:
        pause = 1.0
        for _ in range(8):
            if group_id not in _groups(voice):
                return
            try:
                held = voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)
                if held["VoiceConnectorGroup"]["VoiceConnectorItems"]:
                    voice.update_voice_connector_group(
                        VoiceConnectorGroupId=group_id, Name=name, VoiceConnectorItems=[]
                    )
                else:
                    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)
            except ClientError as exc:
                # an emptying update lands asynchronously, so a delete can still be refused
                if exc.response["Error"]["Code"] not in ("NotFoundException", "BadRequestException"):
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        raise AssertionError("the voice connector group was still listed after 8 teardown rounds")

    return undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListVoiceConnectorGroups reports the caller's group with its member connector and priority,
    follows a rename that empties it, and drops the group once it is deleted.
    """
    voice = ctx.client("chime-sdk-voice")
    left = ctx.time_left()
    budget = max(30.0, min(180.0, (left if left is not None else 600.0) / 5))

    vc = voice.create_voice_connector(
        Name=ctx.unique_name("member-"), AwsRegion=ctx.region, RequireEncryption=True,
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["VoiceConnector"]
    vc_id = vc["VoiceConnectorId"]
    ctx.on_cleanup(_gone_ok(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id)))
    assert _VC_ID.match(vc_id), f"CreateVoiceConnector returned an id of unexpected shape: {vc_id!r}"

    name = ctx.unique_name("routing-")
    deadline = time.monotonic() + budget
    while True:
        try:
            group = voice.create_voice_connector_group(
                Name=name, VoiceConnectorItems=[{"VoiceConnectorId": vc_id, "Priority": 3}]
            )["VoiceConnectorGroup"]
            break
        except ClientError as exc:
            # a connector created moments ago can still answer NotFound to a group create
            if exc.response["Error"]["Code"] != "NotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    group_id = group["VoiceConnectorGroupId"]
    ctx.on_cleanup(_empty_then_delete(voice, group_id, name))
    assert _GROUP_ID.match(group_id), f"group id has unexpected shape: {group_id!r}"
    # a group may span Regions, so its ARN carries no Region
    arn = group["VoiceConnectorGroupArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:chime::{ctx.account}:vcg/{re.escape(group_id)}", arn), (
        f"group ARN {group['VoiceConnectorGroupArn']!r} is not the Region-less vcg/<id> ARN of this account"
    )

    member = [{"VoiceConnectorId": vc_id, "Priority": 3}]
    seen = _groups_until(voice, lambda s: group_id in s, "the new group being listed", budget)
    listed = seen[group_id]
    assert listed["Name"] == name, f"listed group name {listed['Name']!r}, expected {name!r}"
    assert listed["VoiceConnectorGroupArn"] == arn, "listed group ARN differs from the one create returned"
    items = [{"VoiceConnectorId": i["VoiceConnectorId"], "Priority": i["Priority"]}
             for i in listed["VoiceConnectorItems"]]
    assert items == member, f"listed members {items!r}, expected the one connector at priority 3"

    renamed = f"{name}.empty"
    voice.update_voice_connector_group(
        VoiceConnectorGroupId=group_id, Name=renamed, VoiceConnectorItems=[]
    )
    seen = _groups_until(
        voice,
        lambda s: group_id in s and s[group_id]["Name"] == renamed and not s[group_id]["VoiceConnectorItems"],
        "the listed group showing the new name and no members", budget,
    )
    assert seen[group_id]["CreatedTimestamp"] == listed["CreatedTimestamp"], (
        "renaming the group changed its listed CreatedTimestamp"
    )

    voice.delete_voice_connector_group(VoiceConnectorGroupId=group_id)
    _groups_until(voice, lambda s: group_id not in s, "the deleted group leaving the listing", budget)
    try:
        voice.get_voice_connector_group(VoiceConnectorGroupId=group_id)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
    else:
        raise AssertionError("GetVoiceConnectorGroup still returned the deleted group")
    code, message = got
    assert code == "NotFoundException", f"reading the deleted group answered code {code!r}"
    head, tail = "Could not find VoiceConnectorGroup for Id: '", "'"
    assert message.startswith(head) and message.endswith(tail), (
        f"reading the deleted group answered {message.replace(group_id, '<id>')!r}, expected {head!r}<id>{tail!r}"
    )
    assert message[len(head):-len(tail)] == group_id, "the NotFoundException message does not name the deleted group's id"
    vc_after = voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]
    assert vc_after["VoiceConnectorId"] == vc_id, "the member connector vanished with its group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
