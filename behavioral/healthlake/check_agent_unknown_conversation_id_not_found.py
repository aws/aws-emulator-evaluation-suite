"""agent-unknown-conversation-id-not-found."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-unknown-conversation-id-not-found"
GROUP = "agent"
SERVICES = ["healthlake"]

_PROFILE_ID = re.compile(r"[a-f0-9]{32}")
_NEVER_ISSUED = "unissued-conversation-0000"
_ASK = {"Body": "Name one FHIR resource type this profile maps to.", "Type": "normal"}


def _refused_with(fn) -> tuple[str, str]:
    """The (code, message) of the refusal; an accepted call fails loudly with what it returned."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the turn was accepted rather than refused: {accepted!r}")


def _final_event(response) -> tuple[list[str], dict]:
    """Every event kind in the stream, and the EndOfOutputEvent payload (empty if none came)."""
    kinds, last = [], {}
    for event in response["AgentResponse"]:
        kind = next(iter(event))
        kinds.append(kind)
        if kind == "EndOfOutputEvent":
            last = event[kind]
    return kinds, last


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A turn naming a ConversationId the agent never issued is refused with ResourceNotFoundException,
    while the ConversationId the agent did issue continues on the same profile.
    """
    healthlake = ctx.client("healthlake")
    profile = healthlake.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name("sim2real-agentconv-"),
        Source={"ProfileMapping": {"ProfileMapping": {"Resources/Encounter.vm": '{"resourceType": "Encounter"}'}}},
        Tags={"sim2real": CHECK},
    )
    profile_id = profile["ProfileId"]

    def _drop_profile() -> None:
        try:
            healthlake.delete_data_transformation_profile(ProfileId=profile_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_profile)
    assert _PROFILE_ID.fullmatch(profile_id), (
        f"CreateDataTransformationProfile returned a ProfileId of length {len(profile_id)} that is not 32 lowercase hex"
    )

    kinds, opened = _final_event(healthlake.update_profile_with_agent(ProfileId=profile_id, InputMessage=_ASK))
    assert "ErrorEvent" not in kinds, f"the opening turn reported an error event: {kinds!r}"
    issued = opened.get("ConversationId")
    assert isinstance(issued, str) and 1 <= len(issued) <= 36, (
        f"the opening turn issued ConversationId {issued!r}, not a 1-36 character string; event kinds {kinds!r}"
    )

    assert issued != _NEVER_ISSUED, "the agent issued the ConversationId the check uses as never issued"
    for attempt in ("a turn with an unissued ConversationId", "repeating the unissued ConversationId"):
        # A repeat answers the same: the refused turn opened no conversation under that id.
        code, message = _refused_with(
            lambda: healthlake.update_profile_with_agent(
                ProfileId=profile_id, ConversationId=_NEVER_ISSUED, InputMessage=_ASK
            )
        )
        assert code == "ResourceNotFoundException", f"{attempt} answered code {code!r}"
        want = f"Conversation not found: {_NEVER_ISSUED}"
        assert message == want, f"{attempt} answered message {message!r}, expected {want!r}"

    kinds, continued = _final_event(
        healthlake.update_profile_with_agent(ProfileId=profile_id, ConversationId=issued, InputMessage=_ASK)
    )
    assert "ErrorEvent" not in kinds, f"continuing the issued conversation reported an error event: {kinds!r}"
    assert continued.get("ConversationId") == issued, (
        f"continuing the issued conversation answered ConversationId {continued.get('ConversationId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
