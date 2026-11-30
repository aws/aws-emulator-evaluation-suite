"""agent-conversation-of-other-profile-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-conversation-of-other-profile-rejected"
GROUP = "conversation"
SERVICES = ["healthlake"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success raises AssertionError."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, expected a refusal: {outcome!r}")


def _new_profile(ctx, hl, label: str) -> str:
    """A CCDA profile whose delete is registered at once."""
    profile_id = hl.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name(f"sim2real-agent{label}-"),
        Source={"ProfileMapping": {"ProfileMapping": {
            "Resources/Condition.vm": f"#set($owner = '{label}')",
        }}},
        Tags={"sim2real": CHECK},
    )["ProfileId"]

    def drop() -> None:
        try:
            hl.delete_data_transformation_profile(ProfileId=profile_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    return profile_id


def _turn(hl, profile_id: str, conversation: str | None = None) -> dict:
    """One agent turn; the payload of the EndOfOutputEvent that ends it."""
    kwargs = {"ProfileId": profile_id,
              "InputMessage": {"Body": "Which template files does this profile hold?", "Type": "normal"}}
    if conversation:
        kwargs["ConversationId"] = conversation
    tail = None
    for event in hl.update_profile_with_agent(**kwargs)["AgentResponse"]:
        tail = event
    assert tail and "EndOfOutputEvent" in tail, f"the stream ended on {tail!r}, not EndOfOutputEvent"
    return tail["EndOfOutputEvent"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A conversation stays bound to the profile it was opened on: continuing it on another
    profile is a ValidationException, and the conversation still continues on its own profile.
    """
    hl = ctx.client("healthlake")
    owner = _new_profile(ctx, hl, "owner")
    stranger = _new_profile(ctx, hl, "other")

    conversation = _turn(hl, owner).get("ConversationId")
    assert isinstance(conversation, str) and 1 <= len(conversation) <= 36, (
        f"the opening turn on the owning profile returned ConversationId {conversation!r}"
    )

    code, message = _refusal(lambda: hl.update_profile_with_agent(
        ProfileId=stranger,
        ConversationId=conversation,
        InputMessage={"Body": "Which template files does this profile hold?", "Type": "normal"},
    ))
    assert code == "ValidationException", (
        f"continuing the conversation on another profile gave {code!r}, not ValidationException"
    )
    assert (message.startswith("profileId '")
            and message.endswith("' does not match the conversation's profile")
            and stranger in message), (
        f"the refusal message does not name the requested profile as not matching the "
        f"conversation's profile: {message!r}"
    )

    resumed = _turn(hl, owner, conversation)
    assert resumed.get("ConversationId") == conversation, (
        f"after the refusal the owning profile's follow-up reported "
        f"{resumed.get('ConversationId')!r}, not its own conversation"
    )
    own = _turn(hl, stranger).get("ConversationId")
    assert isinstance(own, str) and 1 <= len(own) <= 36 and own != conversation, (
        f"a new conversation on the other profile reported {own!r}; expected an id of its own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
