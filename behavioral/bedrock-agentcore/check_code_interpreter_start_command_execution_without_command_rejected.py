"""code-interpreter-start-command-execution-without-command-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-start-command-execution-without-command-rejected"
GROUP = "code-interpreter-tasks"
SERVICES = ["bedrock-agentcore"]

# The built-in interpreter AWS provides in every Region it serves; no create call precedes it.
_INTERPRETER = "aws.codeinterpreter.v1"
# CodeInterpreterSessionId in the service model, and the lowercase UUID a task is issued as.
_SESSION_ID = re.compile(r"[0-9a-zA-Z]{1,40}")
_TASK_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _call(data, session: str, tool: str, arguments: dict, issued: list | None = None) -> dict:
    """One InvokeCodeInterpreter call reduced to its error flag, joined text and structured part.

    Each taskId a result carries is appended to ``issued`` as it streams, before any later error.
    """
    resp = data.invoke_code_interpreter(
        codeInterpreterIdentifier=_INTERPRETER, sessionId=session, name=tool, arguments=arguments
    )
    flagged, texts, structured = False, [], None
    for event in resp["stream"]:
        result = event.get("result")
        if result is None:
            continue
        flagged = flagged or bool(result.get("isError"))
        for block in result.get("content") or []:
            # A read file arrives as an embedded resource rather than a text block.
            text = block.get("text") or (block.get("resource") or {}).get("text")
            if text:
                texts.append(text)
        structured = result.get("structuredContent") or structured
        if issued is not None and (result.get("structuredContent") or {}).get("taskId"):
            issued.append(result["structuredContent"]["taskId"])
    return {"error": flagged, "text": "\n".join(texts), "structured": structured}


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _finished(data, session: str, task_id: str) -> dict:
    """Poll getTask for at most 90 s until the task leaves its running states."""
    deadline = time.monotonic() + 90
    while True:
        state = _call(data, session, "getTask", {"taskId": task_id})["structured"] or {}
        if state.get("taskStatus") in ("completed", "canceled", "failed"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"task never finished within 90 s; last getTask {state!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """startCommandExecution with no command argument is refused and issues no task, while the
    same tool given a command starts a task that completes and writes the file it names.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-tool.html
    """
    data = ctx.client("bedrock-agentcore")
    session = data.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER,
        name=ctx.unique_name("sim2real-nocmd")[:100],
        sessionTimeoutSeconds=900,
    )["sessionId"]
    ctx.on_cleanup(lambda: data.stop_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, sessionId=session))
    assert isinstance(session, str) and _SESSION_ID.fullmatch(session), (
        f"sessionId is not 1-40 alphanumerics: {type(session).__name__} of {len(str(session))}")

    issued: list = []
    got = _refusal(lambda: _call(data, session, "startCommandExecution", {}, issued))
    assert got == ("ValidationException", "command field is required in argument."), (
        f"startCommandExecution with no command was answered {got!r}")
    assert issued == [], f"the refused call still issued {len(issued)} task id(s) before its error"

    token = uuid.uuid4().hex
    target = f"started-{token[:10]}.txt"
    started = _call(data, session, "startCommandExecution",
                    {"command": f"printf {token} > {target}"})
    assert not started["error"], f"startCommandExecution with a command was refused: {started!r}"
    task_id = started["structured"]["taskId"]
    assert isinstance(task_id, str) and _TASK_ID.fullmatch(task_id), (
        f"the started task was issued a taskId of {len(str(task_id))} characters, not a UUID")
    state = _finished(data, session, task_id)
    assert (state["taskStatus"], state.get("exitCode")) == ("completed", 0), (
        f"the command task ended {state!r}, expected completed with exit code 0")
    written = _call(data, session, "readFiles", {"paths": [target]})
    assert not written["error"] and written["text"] == token, (
        f"the file the command wrote read back as {written!r}, expected exactly its token")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
