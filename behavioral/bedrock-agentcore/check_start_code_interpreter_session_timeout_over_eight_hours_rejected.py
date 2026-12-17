"""start-code-interpreter-session-timeout-over-eight-hours-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-code-interpreter-session-timeout-over-eight-hours-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed code interpreter every account can start sessions on.
_BUILTIN = "aws.codeinterpreter.v1"
_MAX_TIMEOUT_S = 28800


def _stop_if_ready(ci, session_id: str) -> None:
    """Stop the session unless it already reads TERMINATED; only not-found counts as gone."""
    try:
        cur = ci.get_code_interpreter_session(codeInterpreterIdentifier=_BUILTIN, sessionId=session_id)
        if cur["status"] == "TERMINATED":
            return
        ci.stop_code_interpreter_session(codeInterpreterIdentifier=_BUILTIN, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _run_python(ci, session_id: str, code: str) -> tuple:
    """Execute ``code`` in the session; return (stdout text, isError) gathered from the stream."""
    resp = ci.invoke_code_interpreter(
        codeInterpreterIdentifier=_BUILTIN, sessionId=session_id,
        name="executeCode", arguments={"language": "python", "code": code},
    )
    out, failed = [], False
    for event in resp["stream"]:
        result = event.get("result")
        if not result:
            continue
        failed = failed or bool(result.get("isError"))
        stdout = (result.get("structuredContent") or {}).get("stdout")
        if stdout:
            out.append(stdout)
    return "".join(out), failed


def _refusal_of(call):
    """(code, message) of the refusal; an accepted call raises naming what came back."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but a session started: {resp!r}")


def _session_names(ci) -> set:
    names, token = set(), None
    for _ in range(10):
        page = ci.list_code_interpreter_sessions(
            codeInterpreterIdentifier=_BUILTIN, status="READY", maxResults=100,
            **({"nextToken": token} if token else {}),
        )
        names.update(s.get("name") for s in page["items"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("session listing did not end within 10 pages")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A code interpreter session may last at most 28800 s: at that bound it starts, keeps the
    timeout and runs code, while 28801 s is refused and starts no session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    ci = ctx.client("bedrock-agentcore")
    kept_name = ctx.unique_name("sim2real-ci-max-")
    refused_name = ctx.unique_name("sim2real-ci-over-")

    started = ci.start_code_interpreter_session(
        codeInterpreterIdentifier=_BUILTIN, name=kept_name, sessionTimeoutSeconds=_MAX_TIMEOUT_S,
    )
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda: _stop_if_ready(ci, session_id))

    read = ci.get_code_interpreter_session(codeInterpreterIdentifier=_BUILTIN, sessionId=session_id)
    assert (read["status"], read["sessionTimeoutSeconds"], read["name"]) == ("READY", _MAX_TIMEOUT_S, kept_name), (
        f"session at the bound reads {read['status']!r}, timeout {read['sessionTimeoutSeconds']!r}, "
        f"name matches: {read['name'] == kept_name}"
    )
    text, failed = _run_python(ci, session_id, "print(sum(range(10)) * 3)")
    assert (text.strip(), failed) == ("135", False), (
        f"code in the 28800 s session printed {text!r} with isError={failed!r}, expected '135'"
    )

    got = _refusal_of(lambda: ci.start_code_interpreter_session(
        codeInterpreterIdentifier=_BUILTIN, name=refused_name,
        sessionTimeoutSeconds=_MAX_TIMEOUT_S + 1,
    ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'sessionTimeoutSeconds' failed to satisfy "
        f"constraint: Member must have value less than or equal to {_MAX_TIMEOUT_S}",
    )
    assert got == expected, f"a 28801 s timeout answered {got!r}, expected {expected!r}"

    live = _session_names(ci)
    assert kept_name in live, "the session started at the bound is missing from the READY listing"
    assert refused_name not in live, "a READY session carries the name of the refused request"

    ci.stop_code_interpreter_session(codeInterpreterIdentifier=_BUILTIN, sessionId=session_id)
    stop_by = time.monotonic() + 60
    while True:
        final = ci.get_code_interpreter_session(codeInterpreterIdentifier=_BUILTIN, sessionId=session_id)
        if final["status"] == "TERMINATED" or time.monotonic() > stop_by:
            break
        time.sleep(2)
    assert final["status"] == "TERMINATED", f"stopped session reads {final['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
