"""agent-new-conversation-streams-progress-before-end."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-new-conversation-streams-progress-before-end"
GROUP = "event-stream"
SERVICES = ["healthlake"]


def _delete_quietly_if_gone(hl, profile_id: str) -> None:
    """Delete the profile; a ResourceNotFoundException means it is already gone."""
    try:
        hl.delete_data_transformation_profile(ProfileId=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Opening an agent conversation streams ProgressEvent updates, each with a message, before
    the single EndOfOutputEvent that ends the stream.
    """
    hl = ctx.client("healthlake")
    created = hl.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name("sim2real-agentprog-"),
        Source={"ProfileMapping": {"ProfileMapping": {
            "Resources/Encounter.vm": "#set($visit = 'progress-probe')",
        }}},
        Tags={"sim2real": CHECK},
    )
    profile_id = created["ProfileId"]
    ctx.on_cleanup(lambda: _delete_quietly_if_gone(hl, profile_id))

    answer = hl.update_profile_with_agent(
        ProfileId=profile_id,
        InputMessage={"Body": "Summarise what the Encounter template sets.", "Type": "normal"},
    )
    seen = []
    for event in answer["AgentResponse"]:
        seen.extend(event.items())
    order = [name for name, _ in seen]

    assert "ErrorEvent" not in order, f"the agent stream carried an ErrorEvent: {seen!r}"
    assert order.count("EndOfOutputEvent") == 1 and order[-1] == "EndOfOutputEvent", (
        f"expected exactly one EndOfOutputEvent, last in the stream; got {order!r}"
    )
    progress = [body for name, body in seen if name == "ProgressEvent"]
    assert progress, f"a new conversation streamed no ProgressEvent: {order!r}"
    blank = [body for body in progress
             if not isinstance(body.get("Message"), str) or not body["Message"]]
    assert blank == [], f"{len(blank)} ProgressEvent(s) had no string Message: {progress!r}"
    closing = seen[-1][1]
    final = closing.get("FinalResponseMessage")
    assert isinstance(final, str) and final, (
        f"the closing EndOfOutputEvent had no string FinalResponseMessage: {closing!r}"
    )
    conversation = closing.get("ConversationId")
    assert isinstance(conversation, str) and 1 <= len(conversation) <= 36, (
        f"the closing EndOfOutputEvent carried ConversationId {conversation!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
