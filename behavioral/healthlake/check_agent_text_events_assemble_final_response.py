"""agent-text-events-assemble-final-response."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-text-events-assemble-final-response"
GROUP = "event-stream"
SERVICES = ["healthlake"]


def _guarded(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _events(stream) -> list[tuple[str, dict]]:
    """Each event of the agent stream as (member name, payload), in arrival order."""
    collected = []
    for event in stream:
        assert len(event) == 1, f"an agent event carried {sorted(event)!r}, expected one member"
        (kind, payload), = event.items()
        collected.append((kind, payload))
    return collected


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The agent's TextMessageEvent chunks join to exactly the FinalResponseMessage of the one
    EndOfOutputEvent that closes the stream, which also names the new conversation.
    """
    hl = ctx.client("healthlake")
    profile = hl.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name("sim2real-agenttext-"),
        Source={"ProfileMapping": {"ProfileMapping": {
            "Resources/Patient.vm": "#set($greeting = 'chunked-reply')",
        }}},
        Tags={"sim2real": CHECK},
    )
    profile_id = profile["ProfileId"]
    ctx.on_cleanup(_guarded(
        lambda: hl.delete_data_transformation_profile(ProfileId=profile_id),
        "ResourceNotFoundException",
    ))

    reply = hl.update_profile_with_agent(
        ProfileId=profile_id,
        InputMessage={"Body": "Which template files does this profile contain?", "Type": "normal"},
    )
    events = _events(reply["AgentResponse"])
    kinds = [kind for kind, _ in events]

    assert "ErrorEvent" not in kinds, f"the stream reported an error: {events!r}"
    assert kinds and kinds[-1] == "EndOfOutputEvent", f"the stream did not end on EndOfOutputEvent: {kinds!r}"
    assert kinds.count("EndOfOutputEvent") == 1, f"expected one EndOfOutputEvent, got kinds {kinds!r}"

    chunks = [payload["Message"] for kind, payload in events if kind == "TextMessageEvent"]
    assert chunks, f"the agent streamed no TextMessageEvent before ending: {kinds!r}"
    end = events[-1][1]
    assembled = "".join(chunks)
    assert end["FinalResponseMessage"] == assembled, (
        f"FinalResponseMessage {end['FinalResponseMessage']!r} differs from the "
        f"{len(chunks)} joined TextMessageEvent chunks {assembled!r}"
    )

    conversation = end.get("ConversationId")
    assert isinstance(conversation, str) and 1 <= len(conversation) <= 36, (
        f"EndOfOutputEvent of a new conversation carried ConversationId {conversation!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
