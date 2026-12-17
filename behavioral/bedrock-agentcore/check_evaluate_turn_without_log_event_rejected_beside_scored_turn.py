"""evaluate-turn-without-log-event-rejected-beside-scored-turn."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "evaluate-turn-without-log-event-rejected-beside-scored-turn"
GROUP = "evaluate"
SERVICES = ["bedrock-agentcore"]



def _turn(session, salt, end_ns, exchange):
    """One agent invocation span of ``session``; ``exchange`` is (prompt, reply) or None."""
    span = {
        "resource": {"attributes": {"service.name": "s2r-probe.DEFAULT"}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": f"{salt:032x}",
        "spanId": f"{salt:016x}",
        "name": "invoke_agent ArithmeticHelper",
        "kind": "INTERNAL",
        "startTimeUnixNano": end_ns - 2_000_000_000,
        "endTimeUnixNano": end_ns,
        "durationNano": 2_000_000_000,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "ArithmeticHelper",
            "gen_ai.system": "strands-agents",
        },
    }
    if exchange:
        prompt, reply = exchange
        span["events"] = [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": prompt}])}},
            {"name": "gen_ai.choice", "attributes": {"message": reply, "finish_reason": "end_turn"}},
        ]
    return span


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Evaluate over two turns answers 200 with one result per turn: the turn whose span has no prompt
    or reply events carries its own errorCode and errorMessage, while the complete turn is scored
    with label, value and explanation. Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_Evaluate.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    session = ctx.unique_name("sess-")
    now_ns = time.time_ns()
    full = _turn(session, 0x51A7E1, now_ns - 5_000_000_000,
                 ("What is two plus two?", "Two plus two is four."))
    empty = _turn(session, 0x51A7E2, now_ns, None)

    results = agentcore.evaluate(
        evaluatorId="Builtin.Helpfulness",
        evaluationInput={"sessionSpans": [full, empty]},
        evaluationTarget={"traceIds": [full["traceId"], empty["traceId"]]},
    )["evaluationResults"]
    by_trace = {r["context"]["spanContext"]["traceId"]: r for r in results}
    assert len(results) == 2 and set(by_trace) == {full["traceId"], empty["traceId"]}, (
        f"Evaluate answered {len(results)} result(s) for traces {sorted(by_trace)!r}, expected one per turn"
    )
    for r in results:
        assert r["context"]["spanContext"]["sessionId"] == session, (
            f"a result names session {r['context']['spanContext']['sessionId']!r}, expected {session!r}"
        )
        assert r["evaluatorId"] == "Builtin.Helpfulness", f"a result names evaluator {r['evaluatorId']!r}"

    refused = by_trace[empty["traceId"]]
    got = (refused.get("errorCode"), refused.get("errorMessage"))
    want = (
        "LogEventMissingException",
        f"Session span data is incomplete. Span with ID: {empty['spanId']} and name: {empty['name']} is "
        "missing a corresponding log event. Please retry the request with the complete span data",
    )
    assert got == want, f"the empty turn's (errorCode, errorMessage) was {got!r}, expected {want!r}"
    assert "label" not in refused and "value" not in refused, f"the empty turn was still scored: {refused!r}"

    scored = by_trace[full["traceId"]]
    assert "errorCode" not in scored, f"the complete turn carried errorCode {scored.get('errorCode')!r}"
    assert isinstance(scored.get("label"), str) and scored["label"], (
        f"the complete turn's label was {scored.get('label')!r}, expected a non-empty string"
    )
    assert isinstance(scored.get("value"), float) and 0.0 <= scored["value"] <= 1.0, (
        f"the complete turn's value was {scored.get('value')!r}, expected a number from 0 to 1"
    )
    assert isinstance(scored.get("explanation"), str) and scored["explanation"], (
        "the complete turn carried no explanation"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
