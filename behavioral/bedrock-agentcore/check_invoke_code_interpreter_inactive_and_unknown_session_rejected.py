"""invoke-code-interpreter-inactive-and-unknown-session-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-code-interpreter-inactive-and-unknown-session-rejected"
GROUP = "code-interpreter"
SERVICES = ["bedrock-agentcore"]

_BUILT_IN = "aws.codeinterpreter.v1"
_MODULUS = 9973


def _stream_text(response) -> str:
    """Concatenate the text blocks of every result event in an invoke stream."""
    parts = []
    for event in response["stream"]:
        for block in event.get("result", {}).get("content", []):
            if block.get("type") == "text":
                parts.append(block.get("text", ""))
    return "".join(parts)


def _execute(client, session_id: str, code: str) -> str:
    response = client.invoke_code_interpreter(
        codeInterpreterIdentifier=_BUILT_IN,
        sessionId=session_id,
        name="executeCode",
        arguments={"language": "python", "code": code},
    )
    return _stream_text(response)


def _error(fn):
    """The (code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _stop_if_live(client, session_id: str) -> None:
    """Stop the session unless it has already terminated; a failed stop raises."""
    try:
        state = client.get_code_interpreter_session(
            codeInterpreterIdentifier=_BUILT_IN, sessionId=session_id
        )["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "TERMINATED":
        client.stop_code_interpreter_session(
            codeInterpreterIdentifier=_BUILT_IN, sessionId=session_id
        )


def _start(ctx, client) -> str:
    session_id = client.start_code_interpreter_session(
        codeInterpreterIdentifier=_BUILT_IN,
        name=ctx.unique_name("sim2real-behav-ci-"),
        sessionTimeoutSeconds=300,
    )["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _stop_if_live(client, sid))
    return session_id


def _await_terminated(client, session_id: str, budget_s: float = 60.0) -> None:
    """Poll the stopped session until it reads TERMINATED; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        state = client.get_code_interpreter_session(
            codeInterpreterIdentifier=_BUILT_IN, sessionId=session_id
        )["status"]
        if state == "TERMINATED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"session still {state!r} {budget_s}s after it was stopped")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Code runs in a live session; once stopped, InvokeCodeInterpreter on it is refused as not
    active (ValidationException) and a never-started id as not found, while a new session runs it.
    """
    client = ctx.client("bedrock-agentcore")
    nonce = secrets.token_hex(8)
    expected = str(int(nonce, 16) % _MODULUS)
    code = f"print(int('{nonce}', 16) % {_MODULUS})"

    first = _start(ctx, client)
    before = _execute(client, first, code).strip()
    assert before == expected, (
        f"the live session printed {before!r}, expected the computed value {expected!r}"
    )

    client.stop_code_interpreter_session(codeInterpreterIdentifier=_BUILT_IN, sessionId=first)
    _await_terminated(client, first)

    code_got, message = _error(lambda: _execute(client, first, code))
    assert code_got == "ValidationException", (
        f"invoking the stopped session answered {code_got!r}, expected ValidationException"
    )
    assert (
        message.startswith("Code interpreter session ")
        and message.endswith(" is not active")
        and first in message
    ), f"invoking the stopped session answered {message!r}, expected it named as not active"

    never_started = secrets.token_hex(13).upper()
    unknown = _error(lambda: _execute(client, never_started, code))
    assert unknown == (
        "ResourceNotFoundException", f"Session not found for code interpreter: {_BUILT_IN}"
    ), (
        f"invoking a session id that was never started answered {unknown!r}, expected "
        "ResourceNotFoundException naming the interpreter"
    )

    second = _start(ctx, client)
    after = _execute(client, second, code).strip()
    assert after == expected, (
        f"a new session printed {after!r} for the same code, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
