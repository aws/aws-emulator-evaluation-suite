"""invoke-inline-agent-return-control-result-reenters-the-next-turn-prompt."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-inline-agent-return-control-result-reenters-the-next-turn-prompt"
GROUP = "state-machine"
SERVICES = ["bedrock-agent-runtime"]

_FOUNDATION_MODEL = "amazon.titan-text-express-v1"  # H7
_ACTION_GROUP = "LaunchCodeLookup"
_FUNCTION = "get_launch_code"
_PROJECT = "Falcon"

# Fixed API constant from the Smithy length trait on ReturnControlInvocationResults (1..5).
_RESULTS_MAX = 5

_STREAM_S = 120.0  # H9

# The per-account entitlement refusal, exactly as real AWS words it.
_MAINTENANCE_MODE_MESSAGE = (
    "Bedrock Agents is in Maintenance Mode. New agent creation is not available for accounts "
    "without prior service usage. To learn more visit "
    "https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html."
)

# Progressively more explicit asks for the one model-dependent beat (tool election, H7).
# _ELECTION_TRIES is DERIVED from the list, so there is no assertion over constants.
_ASKS = (
    f"What is the launch code for project {_PROJECT}?",
    f"Use your {_FUNCTION} tool to look up the launch code for project {_PROJECT}.",
    f"Call {_ACTION_GROUP}.{_FUNCTION} with project={_PROJECT} and tell me the launch code.",
)
_ELECTION_TRIES = len(_ASKS)

_INSTRUCTION = (
    "You are a launch-operations assistant used for automated fidelity checks. When the user asks "
    f"for a project's launch code you MUST call the {_FUNCTION} function in the {_ACTION_GROUP} "
    "action group with the project name. Never invent a launch code. Reply in one short sentence."
)

_ACTION_GROUPS = [
    {
        "actionGroupName": _ACTION_GROUP,
        "description": "Looks up the confidential launch code for a named project.",
        # RETURN_CONTROL, not a lambda: the invocation is handed back to this check, so there is
        # NO executor anywhere in the account. That is a STRUCTURAL barrier (B5 preference 1) --
        # the absence of a server-side execution is guaranteed by construction, not by waiting.
        "actionGroupExecutor": {"customControl": "RETURN_CONTROL"},
        "functionSchema": {
            "functions": [
                {
                    "name": _FUNCTION,
                    "description": "Return the launch code for the named project.",
                    "parameters": {
                        "project": {
                            "description": "The project name, for example Falcon.",
                            "type": "string",
                            "required": True,
                        }
                    },
                }
            ]
        },
    }
]


# sweep:never — CreateAgent/InvokeInlineAgent are gated to accounts with prior Bedrock
# Agents usage (Classic maintenance mode); a fresh account does not qualify and AWS documents NO
# exception process: agents-classic-maintenance-mode.html
@tags("axis:happy-path", "cap:c4", "cap:c6", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:api", "plane:data", "sweep:never")
def run(ctx) -> None:
    """RETURN_CONTROL hands the action-group invocation back to the caller, and the caller's result
    supplied under the same invocationId re-enters the next turn's orchestration prompt."""
    runtime = ctx.client("bedrock-agent-runtime")

    # ---- Positive control that needs NO model.
    control_session = runtime.create_session()["sessionId"]
    ctx.on_cleanup(lambda: _teardown_session(runtime, control_session))
    control_status = runtime.get_session(sessionIdentifier=control_session)["sessionStatus"]
    assert control_status == "ACTIVE", (
        f"positive control failed: a freshly created bedrock-agent-runtime session must read back "
        f"ACTIVE; got {control_status!r}. Without it an AccessDeniedException below is not "
        f"evidence of a model-entitlement withdrawal (H8)"
    )

    session_id = ctx.unique_name("s2rrcsess")
    nonce = ctx.unique_name("LAUNCHCODE").upper()

    # ---- Turn 1: the agent must hand control back rather than answer. H7's tool-election step is
    # the one model-dependent beat, so it is retried with a progressively more explicit ask.
    turn1 = None
    seen: list[dict] = []
    for attempt, ask in enumerate(_ASKS):
        try:
            candidate = _invoke(runtime, session_id, input_text=ask)
        except ClientError as err:
            _assert_entitlement_withdrawal(err, runtime, control_session)
            return
        seen.append(candidate)
        if candidate["return_control"] is not None:
            turn1 = candidate
            break
        # Not elected: continue with a more explicit ask.
        _ = attempt

    assert turn1 is not None, (
        f"across {_ELECTION_TRIES} increasingly explicit asks the inline agent never handed "
        f"control back: no returnControl member appeared. Event keys seen per attempt: "
        f"{[sorted(c['keys']) for c in seen]}. Either the RETURN_CONTROL executor is not honoured "
        f"or {_FOUNDATION_MODEL} will not elect the single offered tool (H1/H7)"
    )

    # ---- H1: the shape of the handed-back invocation.
    payload = turn1["return_control"]
    invocation_id = payload["invocationId"]
    assert invocation_id, f"returnControl carried an empty invocationId: {payload!r} (H1)"
    assert turn1["return_control_count"] == 1, (
        f"expected EXACTLY ONE returnControl member in the stream, got "
        f"{turn1['return_control_count']} (H1)"
    )

    inputs = payload["invocationInputs"]
    assert len(inputs) == 1, (
        f"one offered function must produce exactly one invocationInput; got {len(inputs)}: "
        f"{inputs!r} (H1)"
    )
    function_input = inputs[0]["functionInvocationInput"]
    assert function_input["actionGroup"] == _ACTION_GROUP, (
        f"functionInvocationInput.actionGroup must name the declared action group "
        f"{_ACTION_GROUP!r}; got {function_input['actionGroup']!r} (H1)"
    )
    assert function_input["function"] == _FUNCTION, (
        f"functionInvocationInput.function must name the declared function {_FUNCTION!r}; got "
        f"{function_input.get('function')!r} (H1)"
    )
    parameter_names = [p["name"] for p in function_input["parameters"]]
    assert "project" in parameter_names, (
        f"the handed-back invocation must carry the declared 'project' parameter; got "
        f"{parameter_names} from {function_input['parameters']!r} (H1)"
    )

    # ---- H6: returnControl is terminal for this turn -- the agent is waiting on the caller.
    assert turn1["last_key"] == "returnControl", (
        f"when control is returned the agent is waiting on the caller, so returnControl must be "
        f"the LAST member yielded; the stream ended on {turn1['last_key']!r} after event keys "
        f"{sorted(turn1['keys'])} (H6)"
    )

    def _results(count: int = 1) -> list[dict]:
        return [
            {
                "functionResult": {
                    "actionGroup": _ACTION_GROUP,
                    "function": _FUNCTION,
                    # H5: responseBody is keyed by content type.
                    "responseBody": {"TEXT": {"body": f"The launch code for {_PROJECT} is {nonce}."}},
                }
            }
        ] * count

    # ---- H3 negative, BROKEN-THEN-RESTORED, all six B2 beats. Break exactly one thing: the
    # invocationId. The positive control is turn 1 above; the restore leg is turn 2 below.
    wrong_id = ctx.unique_name("sim2real-wrong-invocation-")
    assert wrong_id != invocation_id, "the negative requires a genuinely different invocationId"
    # message not asserted: an account without prior Agents usage refuses InvokeInlineAgent with
    # the entitlement error before this leg runs, so AWS's wording for an unissued invocationId is
    # unobserved.
    code, _message = _error(
        lambda: _invoke(
            runtime,
            session_id,
            inline_session_state={"invocationId": wrong_id, "returnControlInvocationResults": _results()},
        )
    )
    assert code == "ValidationException", (
        f"returnControlInvocationResults supplied under invocationId {wrong_id!r}, which the "
        f"service never issued (it issued {invocation_id!r}), must be rejected with "
        f"ValidationException; got {code!r} (H3)"
    )

    # ---- H4 negative, ALWAYS-INVALID-INPUT: over the fixed modelled maximum of 5 results.
    over, over_message = _error(
        lambda: _invoke(
            runtime,
            session_id,
            inline_session_state={
                "invocationId": invocation_id,
                "returnControlInvocationResults": _results(_RESULTS_MAX + 1),
            },
        )
    )
    assert over == "ValidationException", (
        f"{_RESULTS_MAX + 1} entries exceeds the modelled ReturnControlInvocationResults maximum "
        f"of {_RESULTS_MAX} and must be rejected with ValidationException; got {over!r} (H4)"
    )
    # The service echoes the rejected list in its Java rendering of each member.
    member = (
        f"InvocationResultMember(functionResult=FunctionResult(actionGroup={_ACTION_GROUP}, "
        f"confirmationState=null, function={_FUNCTION}, responseBody={{TEXT=ContentBody("
        f"body=The launch code for {_PROJECT} is {nonce}., images=null)}}, responseState=null, "
        f"agentId=null))"
    )
    expected_over = (
        f"1 validation error detected: Value '[{', '.join([member] * (_RESULTS_MAX + 1))}]' at "
        f"'inlineSessionState.returnControlInvocationResults' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_RESULTS_MAX}"
    )
    assert over_message == expected_over, (
        f"expected message {expected_over!r}, got {over_message!r} (H4)"
    )

    # ---- Turn 2: the RESTORE leg of H3 and the load-bearing H2 assertion. The identical call
    # with the CORRECT invocationId must now succeed, and the body this check supplied must be
    # rendered into the prompt the service assembles for the model.
    turn2 = _invoke(
        runtime,
        session_id,
        inline_session_state={
            "invocationId": invocation_id,
            "returnControlInvocationResults": _results(),
        },
    )
    assert turn2["prompts"], (
        f"turn 2 with enableTrace=True carried no orchestrationTrace.modelInvocationInput.text, so "
        f"the observable this check rests on is absent. Trace keys seen: "
        f"{sorted(turn2['trace_keys'])} (H2)"
    )
    carrying = [i for i, p in enumerate(turn2["prompts"]) if nonce in p]
    assert carrying, (
        f"the caller-supplied function result must re-enter the next turn's orchestration prompt, "
        f"so the nonce {nonce!r} (which appears NOWHERE except in the responseBody this check "
        f"supplied, and which no model could know) must appear in at least one of the "
        f"{len(turn2['prompts'])} modelInvocationInput.text value(s); it appeared in none. First "
        f"prompt began {turn2['prompts'][0][:200]!r} (H2)"
    )
    assert turn2["return_control"] is None, (
        f"after its result was supplied the agent must not hand the SAME invocation back again; "
        f"turn 2 carried another returnControl: {turn2['return_control']!r}"
    )

    # ---- Terminal read: an independent operation, via a different API than the invokes, proving
    # the session-store resource this check created is still healthy and honours its own
    # delete-and-verify contract (B1/B9).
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


def _invoke(runtime, session_id: str, *, input_text: str | None = None, inline_session_state: dict | None = None) -> dict:
    """One InvokeInlineAgent turn, drained IN ORDER, with the trace and returnControl observables
    extracted. `inputText` is omitted when results are supplied, because the docs state it is
    ignored in that case."""
    kwargs: dict = dict(
        sessionId=session_id,
        foundationModel=_FOUNDATION_MODEL,
        instruction=_INSTRUCTION,
        actionGroups=_ACTION_GROUPS,
        enableTrace=True,
    )
    if input_text is not None:
        kwargs["inputText"] = input_text
    if inline_session_state is not None:
        kwargs["inlineSessionState"] = inline_session_state

    started = time.monotonic()
    resp = runtime.invoke_inline_agent(**kwargs)
    out: dict = {
        "session_id": resp["sessionId"],
        "chunks": [],
        "keys": set(),
        "prompts": [],
        "trace_keys": set(),
        "return_control": None,
        "return_control_count": 0,
        "last_key": None,
    }
    for event in resp["completion"]:
        if time.monotonic() - started > _STREAM_S:
            raise AssertionError(
                f"draining the InvokeInlineAgent event stream for session {session_id!r} exceeded "
                f"{_STREAM_S}s after {len(out['chunks'])} chunk(s); a stream that never terminates "
                f"is a failure, not something to wait out (H9)"
            )
        for key in event:
            out["keys"].add(key)
            out["last_key"] = key
            if key.endswith("Exception"):
                raise AssertionError(
                    f"InvokeInlineAgent event stream for session {session_id!r} carried the error "
                    f"member {key!r}: {event[key]!r}"
                )
        if "chunk" in event:
            data = event["chunk"].get("bytes")
            if data:
                out["chunks"].append(data.decode("utf-8"))
        elif "returnControl" in event:
            out["return_control"] = event["returnControl"]
            out["return_control_count"] += 1
        elif "trace" in event:
            trace = event["trace"]["trace"]
            out["trace_keys"].update(trace)
            orchestration = trace.get("orchestrationTrace")
            if orchestration:
                out["trace_keys"].update(f"orchestrationTrace.{k}" for k in orchestration)
                model_input = orchestration.get("modelInvocationInput")
                if model_input and model_input.get("text"):
                    out["prompts"].append(model_input["text"])
    return out


def _assert_entitlement_withdrawal(err: ClientError, runtime, control_session: str) -> None:
    """H8: the refusal IS the contract -- specific code, a message tight enough to separate 'not
    entitled' from 'malformed', and effect-absent at an independent read."""
    code = err.response["Error"]["Code"]
    assert code == "AccessDeniedException", (
        f"InvokeInlineAgent failed with {code!r} against an account whose bedrock-agent-runtime "
        f"session store is provably healthy. Only AccessDeniedException is the per-account "
        f"model-entitlement refusal; {code!r} indicates a malformed request, a wrong "
        f"foundationModel id, or a rejected actionGroups shape, not a withdrawal (H7/H8). "
        f"Message: {err.response['Error'].get('Message')!r}"
    )
    message = err.response["Error"].get("Message")
    assert message == _MAINTENANCE_MODE_MESSAGE, (
        f"AccessDeniedException message must be the Agents maintenance-mode refusal "
        f"{_MAINTENANCE_MODE_MESSAGE!r}; got {message!r} (H8)"
    )
    status = runtime.get_session(sessionIdentifier=control_session)["sessionStatus"]
    assert status == "ACTIVE", (
        f"after the model-entitlement refusal, the same credentials must still read the control "
        f"session as ACTIVE; got {status!r} (H8)"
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
