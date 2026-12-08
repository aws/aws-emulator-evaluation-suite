"""invoke-assistant-conversation-turns-deliver-output-events."""
from __future__ import annotations

import uuid

from behavioral_harness import tags

CHECK = "invoke-assistant-conversation-turns-deliver-output-events"
GROUP = "event-stream"
SERVICES = ["iotsitewise"]


def _outputs(resp) -> list[dict]:
    """The payloads of every output event in the response stream."""
    found = []
    for event in resp["body"]:
        if "output" in event:
            found.append(event["output"])
    return found


# sweep:never — InvokeAssistant bills a paid IoT SiteWise Assistant fee in the account; record it only attended
@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data", "sweep:never")
def run(ctx) -> None:
    """A conversation opened under a caller-chosen ID keeps that ID across turns, and every turn
    streams an output event carrying a non-empty message.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_InvokeAssistant.html
    """
    sw = ctx.client("iotsitewise")
    conversation = str(uuid.uuid4())

    for turn, text in enumerate(("Hello.", "What can you help me with?"), start=1):
        resp = sw.invoke_assistant(message=text, conversationId=conversation)
        echoed = resp["conversationId"]
        assert echoed == conversation, (
            f"turn {turn} answered under conversation {echoed!r}, not the caller's {conversation!r}"
        )
        outputs = _outputs(resp)
        assert outputs, f"turn {turn} streamed no output event"
        empty = [o for o in outputs if not str(o.get("message", "")).strip()]
        assert not empty, f"turn {turn}: {len(empty)} output event(s) had no message: {empty!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
