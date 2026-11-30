"""agent-conversation-from-other-profile-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-conversation-from-other-profile-rejected"
GROUP = "agent"
SERVICES = ["healthlake"]

_MAPPING = {"Resources/Patient.vm": '{"resourceType": "Patient"}'}
_PROFILE_ID = re.compile(r"[a-f0-9]{32}")
_QUESTION = {"Body": "Which FHIR resource types can this profile emit? One line, please.", "Type": "normal"}


def _expect_refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that is accepted fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the agent accepted the turn instead of refusing it: {answer!r}")


def _turn(healthlake, profile_id: str, conversation_id: str | None = None) -> str:
    """Send one agent turn, read its whole event stream, and return the turn's ConversationId."""
    kwargs = {"ProfileId": profile_id, "InputMessage": _QUESTION}
    if conversation_id is not None:
        kwargs["ConversationId"] = conversation_id
    stream = healthlake.update_profile_with_agent(**kwargs)["AgentResponse"]
    kinds, final = [], None
    for event in stream:
        kind = next(iter(event))
        kinds.append(kind)
        if kind == "EndOfOutputEvent":
            final = event[kind]
    assert "ErrorEvent" not in kinds, f"the agent turn reported an error event; event kinds were {kinds!r}"
    assert kinds and kinds[-1] == "EndOfOutputEvent", f"the stream did not end with EndOfOutputEvent: {kinds!r}"
    conversation = final.get("ConversationId")
    assert isinstance(conversation, str) and 1 <= len(conversation) <= 36, (
        f"EndOfOutputEvent carried a ConversationId of type {type(conversation).__name__} and length "
        f"{len(conversation) if isinstance(conversation, str) else 'n/a'}, not a 1-36 character string"
    )
    return conversation


def _profile(ctx, healthlake, suffix: str) -> str:
    created = healthlake.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name(f"sim2real-agentbind-{suffix}-"),
        Source={"ProfileMapping": {"ProfileMapping": dict(_MAPPING)}},
        Tags={"sim2real": CHECK},
    )
    profile_id = created["ProfileId"]
    ctx.on_cleanup(_teardown(lambda: healthlake.delete_data_transformation_profile(ProfileId=profile_id)))
    assert _PROFILE_ID.fullmatch(profile_id), (
        f"CreateDataTransformationProfile returned a ProfileId of length {len(profile_id)} that is not 32 lowercase hex"
    )
    return profile_id


def _teardown(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A conversation the agent opened on one profile cannot be continued on another profile:
    the turn is refused with ValidationException and the other profile's draft stays as it was.
    """
    healthlake = ctx.client("healthlake")
    owner = _profile(ctx, healthlake, "a")
    stranger = _profile(ctx, healthlake, "b")

    conversation = _turn(healthlake, owner)

    got = _expect_refusal(
        lambda: healthlake.update_profile_with_agent(
            ProfileId=stranger, ConversationId=conversation, InputMessage=_QUESTION
        )
    )
    code, message = got
    assert code == "ValidationException", f"continuing a conversation on another profile answered code {code!r}"
    assert message.startswith("profileId '") and message.endswith("' does not match the conversation's profile"), (
        f"continuing a conversation on another profile answered message {message!r}, expected "
        "\"profileId '<the refused profile>' does not match the conversation's profile\""
    )

    draft = healthlake.get_data_transformation_profile(ProfileId=stranger, ProfileVersion=0)
    assert draft["Version"] == 0, f"the other profile's draft read back as version {draft['Version']!r}"
    assert draft["ProfileMapping"] == _MAPPING, (
        f"the refused turn changed the other profile's draft mapping to {draft['ProfileMapping']!r}"
    )

    continued = _turn(healthlake, owner, conversation)
    assert continued == conversation, (
        f"continuing on the owning profile answered ConversationId {continued!r}, not the one it opened"
    )

    fresh = _turn(healthlake, stranger)
    assert fresh != conversation, "a new conversation on the other profile reused the first profile's id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
