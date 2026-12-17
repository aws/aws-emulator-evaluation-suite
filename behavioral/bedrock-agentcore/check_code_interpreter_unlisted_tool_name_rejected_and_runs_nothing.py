"""code-interpreter-unlisted-tool-name-rejected-and-runs-nothing."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-unlisted-tool-name-rejected-and-runs-nothing"
GROUP = "code-interpreter-tools"
SERVICES = ["bedrock-agentcore"]

_INTERPRETER = "aws.codeinterpreter.v1"
_NAME_REFUSED = ("1 validation error detected: Value at 'name' failed to satisfy constraint: Member must "
                 "satisfy enum value set: [readFiles, executeCode, stopTask, startCommandExecution, "
                 "removeFiles, executeCommand, writeFiles, listFiles, getTask]")


def _stop_session(agc, session_id: str) -> None:
    """Stop the sandbox session; a session already gone counts as stopped."""
    try:
        agc.stop_code_interpreter_session(codeInterpreterIdentifier=_INTERPRETER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _tool(agc, session_id: str, name: str, arguments: dict) -> dict:
    """The single result event of a tool call that is expected to open its stream."""
    resp = agc.invoke_code_interpreter(
        codeInterpreterIdentifier=_INTERPRETER, sessionId=session_id, name=name, arguments=arguments)
    events = [ev["result"] for ev in resp["stream"] if "result" in ev]
    assert len(events) == 1, f"{name} answered {len(events)} result events: {events!r}"
    return events[0]


def _refused(call) -> tuple:
    """(HTTP status, code, message) of a call refused before any stream opens; success raises."""
    try:
        resp = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    try:
        streamed = list(resp["stream"])
    except ClientError as exc:
        raise AssertionError(f"the call opened a stream and failed inside it: {exc.response['Error']!r}") from exc
    raise AssertionError(f"the call was accepted and streamed {streamed!r}")


def _marker_present(agc, session_id: str, marker: str) -> bool:
    """Whether the sandbox's working directory lists ``marker``, read through the listFiles tool."""
    listing = _tool(agc, session_id, "listFiles", {"directoryPath": "."})
    assert not listing.get("isError"), f"listFiles failed: {listing!r}"
    return any(marker in str(block) for block in listing["content"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Code runs only through the tool named executeCode: an unlisted name or a case variant is
    refused with a 400 before anything runs, and the same code then runs under executeCode.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-tool.html
    """
    agc = ctx.client("bedrock-agentcore")
    session_id = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, name=ctx.unique_name("sim2real-ci-toolname-"),
        sessionTimeoutSeconds=900)["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _stop_session(agc, sid))

    marker = f"toolname_{uuid.uuid4().hex[:10]}.txt"
    token = uuid.uuid4().hex[:12]
    code = f"open({marker!r}, 'w').write({token!r})\nprint(len({token!r}) * 7)"
    arguments = {"language": "python", "code": code}

    assert not _marker_present(agc, session_id, marker), f"{marker} existed in a fresh session"

    for name in ("runCode", "ExecuteCode"):
        got = _refused(lambda n=name: agc.invoke_code_interpreter(
            codeInterpreterIdentifier=_INTERPRETER, sessionId=session_id, name=n, arguments=arguments))
        assert got == (400, "ValidationException", _NAME_REFUSED), f"tool name {name!r} was answered {got!r}"

    assert not _marker_present(agc, session_id, marker), (
        f"{marker} exists after the refused calls: code ran under a tool name other than executeCode")

    ran = _tool(agc, session_id, "executeCode", arguments)
    assert not ran.get("isError"), f"executeCode failed: {ran!r}"
    printed = "".join(block.get("text", "") for block in ran["content"]).strip()
    assert printed == str(len(token) * 7), f"executeCode printed {printed!r}, expected {len(token) * 7}"

    read = _tool(agc, session_id, "readFiles", {"paths": [marker]})
    assert not read.get("isError"), f"readFiles of {marker} failed: {read!r}"
    assert token in str(read["content"]), (
        f"readFiles of the file executeCode wrote did not return its text; content {read['content']!r}")
    assert _marker_present(agc, session_id, marker), f"listFiles does not show {marker} after executeCode"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
