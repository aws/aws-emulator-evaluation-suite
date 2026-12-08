"""invoke-assistant-traced-stream-delivers-trace-events."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "invoke-assistant-traced-stream-delivers-trace-events"
GROUP = "event-stream"
SERVICES = ["iotsitewise"]


def _events(resp) -> list[tuple[str, dict]]:
    """Every event the response stream carried, as (member name, payload) in arrival order."""
    seen = []
    for event in resp["body"]:
        for kind, payload in event.items():
            seen.append((kind, payload))
    return seen


# sweep:never — InvokeAssistant bills a paid IoT SiteWise Assistant fee in the account; record it only attended
@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data", "sweep:never")
def run(ctx) -> None:
    """With enableTrace the assistant stream carries trace events with text beside its output event;
    the same question untraced carries output and no trace event.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_InvokeAssistant.html
    """
    sw = ctx.client("iotsitewise")
    question = "Which asset models exist in this Region?"

    traced = _events(sw.invoke_assistant(message=question, enableTrace=True))
    traced_kinds = [k for k, _ in traced]
    traces = [p for k, p in traced if k == "trace"]
    assert traces, f"a traced invocation streamed kinds {traced_kinds!r} with no trace event"
    blank = [p for p in traces if not str(p.get("text", "")).strip()]
    assert not blank, f"{len(blank)} of {len(traces)} trace events carried no text: {blank!r}"
    assert "output" in traced_kinds, f"a traced invocation streamed kinds {traced_kinds!r}, no output"

    plain = _events(sw.invoke_assistant(message=question))
    plain_kinds = [k for k, _ in plain]
    assert "output" in plain_kinds, f"an untraced invocation streamed kinds {plain_kinds!r}, no output"
    assert "trace" not in plain_kinds, (
        f"an invocation without enableTrace streamed kinds {plain_kinds!r}, including trace events"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
