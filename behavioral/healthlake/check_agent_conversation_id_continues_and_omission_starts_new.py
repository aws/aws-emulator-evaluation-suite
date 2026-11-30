"""agent-conversation-id-continues-and-omission-starts-new."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-conversation-id-continues-and-omission-starts-new"
GROUP = "conversation"
SERVICES = ["healthlake"]


def _remove_profile(hl, profile_id: str):
    def remove() -> None:
        try:
            hl.delete_data_transformation_profile(ProfileId=profile_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return remove


def _closing_event(hl, profile_id: str, text: str, conversation: str | None = None) -> dict:
    """Send one turn and return the EndOfOutputEvent payload that ends its stream."""
    request = {"ProfileId": profile_id, "InputMessage": {"Body": text, "Type": "normal"}}
    if conversation is not None:
        request["ConversationId"] = conversation
    members = [m for event in hl.update_profile_with_agent(**request)["AgentResponse"]
               for m in event.items()]
    names = [name for name, _ in members]
    assert names and names[-1] == "EndOfOutputEvent" and names.count("EndOfOutputEvent") == 1, (
        f"turn {text!r} did not end on a single EndOfOutputEvent: {names!r}"
    )
    return members[-1][1]


@tags("axis:happy-path", "cap:c1", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A turn sent with the returned ConversationId continues that conversation and reports the
    same id; a turn that omits it opens a conversation with a different id.
    """
    hl = ctx.client("healthlake")
    profile_id = hl.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name("sim2real-agentconv-"),
        Source={"ProfileMapping": {"ProfileMapping": {
            "Resources/Observation.vm": "#set($vital = 'multi-turn')",
        }}},
        Tags={"sim2real": CHECK},
    )["ProfileId"]
    ctx.on_cleanup(_remove_profile(hl, profile_id))

    opened = _closing_event(hl, profile_id, "Name the template files in this profile.")
    first_id = opened.get("ConversationId")
    assert isinstance(first_id, str) and 1 <= len(first_id) <= 36, (
        f"the opening turn returned ConversationId {first_id!r}, not a 1-36 character string"
    )

    followed = _closing_event(hl, profile_id, "Thank you. Which of them maps Observation?", first_id)
    assert followed.get("ConversationId") == first_id, (
        f"a follow-up sent with ConversationId of length {len(first_id)} came back as "
        f"{followed.get('ConversationId')!r}, not the same conversation"
    )

    fresh = _closing_event(hl, profile_id, "Name the template files in this profile.")
    fresh_id = fresh.get("ConversationId")
    assert isinstance(fresh_id, str) and 1 <= len(fresh_id) <= 36 and fresh_id != first_id, (
        f"a turn without ConversationId reported {fresh_id!r}; expected a new 1-36 character id "
        f"distinct from the earlier conversation"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
