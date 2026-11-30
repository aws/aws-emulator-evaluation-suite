"""invoke-inline-agent-stream-final-response-flag-changes-chunk-framing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-inline-agent-stream-final-response-flag-changes-chunk-framing"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_FOUNDATION_MODEL = "amazon.titan-text-express-v1"  # H6
_COUNT_TO = 40  # H5
_PROMPT = (
    f"Count from 1 to {_COUNT_TO}. Put each number on its own line. Output nothing else -- no "
    "preamble, no commentary."
)
_INSTRUCTION = (
    "You are a minimal test assistant used for automated fidelity checks. Follow the user's "
    "formatting instructions exactly and add nothing of your own."
)

# Fixed API constant: StreamingConfigurations.applyGuardrailInterval carries range {min: 1}.
_GUARDRAIL_INTERVAL_MIN = 1

_MIN_SPREAD_S = 0.0  # H2: strict inequality only -- no latency assumption
_STREAM_S = 150.0  # H8

# The per-account entitlement refusal, exactly as real AWS words it.
_MAINTENANCE_MODE_MESSAGE = (
    "Bedrock Agents is in Maintenance Mode. New agent creation is not available for accounts "
    "without prior service usage. To learn more visit "
    "https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html."
)


# sweep:never — CreateAgent/InvokeInlineAgent are gated to accounts with prior Bedrock
# Agents usage (Classic maintenance mode); a fresh account does not qualify and AWS documents NO
# exception process: agents-classic-maintenance-mode.html
@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:api", "plane:data", "sweep:never")
def run(ctx) -> None:
    """streamFinalResponse=True frames one inline-agent completion into strictly more, genuinely
    time-separated chunks than streamFinalResponse=False does for the same prompt."""
    runtime = ctx.client("bedrock-agent-runtime")

    # ---- Positive control that needs NO model.
    control_session = runtime.create_session()["sessionId"]
    ctx.on_cleanup(lambda: _teardown_session(runtime, control_session))
    control_status = runtime.get_session(sessionIdentifier=control_session)["sessionStatus"]
    assert control_status == "ACTIVE", (
        f"positive control failed: a freshly created bedrock-agent-runtime session must read back "
        f"ACTIVE; got {control_status!r}. Without it an AccessDeniedException below is not "
        f"evidence of a model-entitlement withdrawal (H7)"
    )

    # Two fresh session ids so neither arm inherits the other's conversation history -- the arms
    # must differ in the streaming flag and in NOTHING else.
    try:
        off = _invoke(runtime, ctx.unique_name("s2rsfroff"), stream_final_response=False)
    except ClientError as err:
        _assert_entitlement_withdrawal(err, runtime, control_session)
        return
    on = _invoke(runtime, ctx.unique_name("s2rsfron"), stream_final_response=True)

    # ---- H3: both arms actually worked, so H1 compares two working arms.
    assert off["count"] >= 1, (
        f"the streamFinalResponse=False arm yielded no chunk members at all. Event keys seen: "
        f"{sorted(off['keys'])} (H3)"
    )
    assert off["text"], (
        f"the streamFinalResponse=False arm reassembled to an empty completion from "
        f"{off['count']} chunk(s) (H3)"
    )
    assert on["text"], (
        f"the streamFinalResponse=True arm reassembled to an empty completion from "
        f"{on['count']} chunk(s) (H3)"
    )
    assert all(c for c in on["chunks"]), (
        f"every chunk of a streamed completion must carry bytes; got chunk lengths "
        f"{[len(c) for c in on['chunks']]} (H1)"
    )

    # ---- H1: the flag changes the framing. Comparative, so no chunk count is pinned and no
    # recording can carry the expected value.
    assert on["count"] >= 2, (
        f"streamFinalResponse=True must deliver the final response incrementally, so the stream "
        f"must carry at least 2 chunk members; got {on['count']} for a {len(on['text'])}-character "
        f"answer. A single frame here is exactly the buffered-blob failure this check exists to "
        f"catch (H1/H5)"
    )
    assert on["count"] > off["count"], (
        f"streamFinalResponse must CHANGE the framing: the streaming arm produced {on['count']} "
        f"chunk(s) for {len(on['text'])} characters and the non-streaming arm produced "
        f"{off['count']} chunk(s) for {len(off['text'])} characters. Equal counts mean the flag "
        f"was accepted and ignored (H1)"
    )

    # ---- H2: the chunks are genuinely spread over time, not sliced from a finished buffer.
    spread = on["last_at"] - on["first_at"]
    assert spread > _MIN_SPREAD_S, (
        f"the {on['count']} chunks of the streaming arm all arrived at the same instant "
        f"(first at {on['first_at']:.6f}s, last at {on['last_at']:.6f}s after the call, spread "
        f"{spread:.6f}s). Real incremental delivery separates them in time; a target that buffers "
        f"the whole answer and then slices it into frames satisfies the count assertion but not "
        f"this one (H2)"
    )
    assert on["first_at"] < on["total_s"], (
        f"the first chunk must arrive before the stream finishes; first_at={on['first_at']:.6f}s, "
        f"total={on['total_s']:.6f}s (H2)"
    )

    # ---- H4 negative, ALWAYS-INVALID-INPUT: below the fixed modelled minimum. The two arms above
    # are the positive control that separates "rejects 0" from "rejects every streaming request".
    # message not asserted.
    code, _message = _error(
        lambda: _invoke(
            runtime,
            ctx.unique_name("s2rsfrneg"),
            stream_final_response=True,
            apply_guardrail_interval=_GUARDRAIL_INTERVAL_MIN - 1,
        )
    )
    assert code == "ValidationException", (
        f"applyGuardrailInterval={_GUARDRAIL_INTERVAL_MIN - 1} is below the modelled minimum "
        f"{_GUARDRAIL_INTERVAL_MIN} and must be rejected with ValidationException; got {code!r} (H4)"
    )

    # Effect-absent plus a re-proof of the wiring: the identical streaming request WITHOUT the
    # invalid interval still streams, so the rejection was about that member alone.
    again = _invoke(runtime, ctx.unique_name("s2rsfrre"), stream_final_response=True)
    assert again["count"] >= 2, (
        f"after the applyGuardrailInterval rejection, an identical streaming request without that "
        f"member must still deliver >=2 chunks; got {again['count']} (H4)"
    )

    # ---- Terminal read: an independent operation, via a different API than the invokes, proving
    # the session-store resource this check created is healthy and honours delete-and-verify
    # (B1/B9).
    runtime.end_session(sessionIdentifier=control_session)
    ended = runtime.get_session(sessionIdentifier=control_session)["sessionStatus"]
    assert ended == "ENDED", f"the control session must read back ENDED after end_session; got {ended!r}"
    runtime.delete_session(sessionIdentifier=control_session)
    gone, gone_message = _error(lambda: runtime.get_session(sessionIdentifier=control_session))
    assert gone == "ResourceNotFoundException", (
        f"after delete_session, GetSession on the dead id must fail with "
        f"ResourceNotFoundException; got {gone!r}"
    )
    expected_gone = f"Session with ID {control_session} not found"
    assert gone_message == expected_gone, (
        f"expected GetSession message {expected_gone!r}, got {gone_message!r}"
    )


def _invoke(
    runtime,
    session_id: str,
    *,
    stream_final_response: bool,
    apply_guardrail_interval: int | None = None,
) -> dict:
    """One InvokeInlineAgent turn, recording each chunk's ARRIVAL TIME off a monotonic clock.

    The clock is read per event rather than after the drain, because the arrival PATTERN is the
    subject; a value taken after the loop could not distinguish incremental from buffered delivery.
    """
    streaming: dict = {"streamFinalResponse": stream_final_response}
    if apply_guardrail_interval is not None:
        streaming["applyGuardrailInterval"] = apply_guardrail_interval

    started = time.monotonic()
    resp = runtime.invoke_inline_agent(
        sessionId=session_id,
        foundationModel=_FOUNDATION_MODEL,
        instruction=_INSTRUCTION,
        inputText=_PROMPT,
        streamingConfigurations=streaming,
    )
    chunks: list[str] = []
    arrivals: list[float] = []
    keys: set[str] = set()
    for event in resp["completion"]:
        now = time.monotonic()
        if now - started > _STREAM_S:
            raise AssertionError(
                f"draining the InvokeInlineAgent event stream for session {session_id!r} exceeded "
                f"{_STREAM_S}s after {len(chunks)} chunk(s); a stream that never terminates is a "
                f"failure, not something to wait out (H8)"
            )
        for key in event:
            keys.add(key)
            if key.endswith("Exception"):
                raise AssertionError(
                    f"InvokeInlineAgent event stream for session {session_id!r} carried the error "
                    f"member {key!r}: {event[key]!r}"
                )
        if "chunk" in event:
            data = event["chunk"].get("bytes")
            if data:
                chunks.append(data.decode("utf-8"))
                arrivals.append(now - started)
    total_s = time.monotonic() - started
    assert arrivals, (
        f"session {session_id!r} yielded no chunk members, so no arrival pattern exists to "
        f"compare. Event keys seen: {sorted(keys)}"
    )
    return {
        "chunks": chunks,
        "count": len(chunks),
        "text": "".join(chunks),
        "keys": keys,
        "first_at": arrivals[0],
        "last_at": arrivals[-1],
        "total_s": total_s,
    }


def _assert_entitlement_withdrawal(err: ClientError, runtime, control_session: str) -> None:
    """H7: the refusal IS the contract -- specific code, a message tight enough to separate 'not
    entitled' from 'malformed', and effect-absent at an independent read."""
    code = err.response["Error"]["Code"]
    assert code == "AccessDeniedException", (
        f"InvokeInlineAgent failed with {code!r} against an account whose bedrock-agent-runtime "
        f"session store is provably healthy. Only AccessDeniedException is the per-account "
        f"model-entitlement refusal; {code!r} indicates a malformed request, a wrong "
        f"foundationModel id, or streaming being unsupported for that model, not a withdrawal "
        f"(H6/H7). Message: {err.response['Error'].get('Message')!r}"
    )
    message = err.response["Error"].get("Message")
    assert message == _MAINTENANCE_MODE_MESSAGE, (
        f"AccessDeniedException message must be the Agents maintenance-mode refusal "
        f"{_MAINTENANCE_MODE_MESSAGE!r}; got {message!r} (H7)"
    )
    status = runtime.get_session(sessionIdentifier=control_session)["sessionStatus"]
    assert status == "ACTIVE", (
        f"after the model-entitlement refusal, the same credentials must still read the control "
        f"session as ACTIVE; got {status!r} (H7)"
    )


def _error(fn) -> tuple[str, str | None]:
    """Return the ClientError (code, message), or RAISE on unexpected success."""
    try:
        fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError("expected the call to be rejected, but it succeeded")


def _teardown_session(runtime, session_id: str) -> None:
    """Teardown-only best effort, scoped to the one session this check created."""
    for call in (
        lambda: runtime.end_session(sessionIdentifier=session_id),
        lambda: runtime.delete_session(sessionIdentifier=session_id),
    ):
        try:
            call()
        except ClientError:
            pass


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
