"""code-interpreter-stop-task-never-issued-task-id-rejected."""
from __future__ import annotations

import re
import time
import uuid

from behavioral_harness import tags

CHECK = "code-interpreter-stop-task-never-issued-task-id-rejected"
GROUP = "code-interpreter-tasks"
SERVICES = ["bedrock-agentcore"]

# The built-in interpreter AWS provides in every Region it serves; no create call precedes it.
_INTERPRETER = "aws.codeinterpreter.v1"
_DONE = frozenset({"completed", "canceled", "failed"})
# CodeInterpreterSessionId in the service model, and the lowercase UUID a task is issued as.
_SESSION_ID = re.compile(r"[0-9a-zA-Z]{1,40}")
_TASK_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _tool(data, session: str, name: str, **arguments) -> dict:
    """Run one tool call and fold its event stream into {error, text, structured}."""
    resp = data.invoke_code_interpreter(
        codeInterpreterIdentifier=_INTERPRETER, sessionId=session, name=name, arguments=arguments
    )
    out = {"error": False, "text": [], "structured": None}
    for event in resp["stream"]:
        piece = event.get("result")
        if piece is None:
            continue
        out["error"] = out["error"] or bool(piece.get("isError"))
        for block in piece.get("content") or []:
            # readFiles returns a file's bytes as an embedded resource, not a text block.
            body = block.get("text") or (block.get("resource") or {}).get("text")
            if body:
                out["text"].append(body)
        if piece.get("structuredContent"):
            out["structured"] = piece["structuredContent"]
    out["text"] = "\n".join(out["text"])
    return out


def _settled(data, session: str, task_id: str, budget_s: float, wanted=_DONE) -> dict:
    """getTask's structured content once the task's status is one of ``wanted``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _tool(data, session, "getTask", taskId=task_id)
        status = (got["structured"] or {}).get("taskStatus")
        if status in wanted:
            return got["structured"]
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {status!r} after {budget_s}s: {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """stopTask naming a task id the session never issued is refused and stops nothing: a running
    task finishes and writes its file, while stopTask with that task's own id ends a twin early.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-tool.html
    """
    data = ctx.client("bedrock-agentcore")
    session = data.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER,
        name=ctx.unique_name("sim2real-stopunk")[:100],
        sessionTimeoutSeconds=900,
    )["sessionId"]
    ctx.on_cleanup(lambda: data.stop_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, sessionId=session))
    assert isinstance(session, str) and _SESSION_ID.fullmatch(session), (
        f"sessionId is not 1-40 alphanumerics: {type(session).__name__} of {len(str(session))}")

    stamp = uuid.uuid4().hex[:12]
    survivor_file = f"survivor-{stamp}.txt"
    survivor = _tool(data, session, "startCommandExecution",
                     command=f"sleep 15 && printf {stamp} > {survivor_file}")
    assert not survivor["error"], f"startCommandExecution refused the task: {survivor!r}"
    survivor_id = survivor["structured"]["taskId"]
    assert isinstance(survivor_id, str) and _TASK_ID.fullmatch(survivor_id), (
        f"the running task was issued a taskId of {len(str(survivor_id))} characters, not a UUID")

    stranger = str(uuid.uuid4())
    refused = _tool(data, session, "stopTask", taskId=stranger)
    assert refused["error"] is True, (
        f"stopTask on a task id this session never issued was not reported as an error: {refused!r}")
    assert refused["text"].startswith("Error executing tool stop_task: Task not found: ") and (
        refused["text"].endswith(stranger)), (
        f"stopTask on an unknown task id reported {refused['text']!r}")
    looked_up = _tool(data, session, "getTask", taskId=stranger)
    assert looked_up["error"] is True, f"getTask on the never-issued id answered {looked_up!r}"
    assert looked_up["text"].startswith("Error executing tool get_task: Task not found: ") and (
        looked_up["text"].endswith(stranger)), (
        f"getTask on the never-issued id reported {looked_up['text']!r}")

    finished = _settled(data, session, survivor_id, 120)
    assert (finished["taskStatus"], finished.get("exitCode")) == ("completed", 0), (
        f"the running task, untouched by the refused stop, ended {finished!r}")
    read = _tool(data, session, "readFiles", paths=[survivor_file])
    assert not read["error"] and stamp in read["text"], (
        f"the surviving task's file did not hold its stamp: {read!r}")

    twin = _tool(data, session, "startCommandExecution",
                 command=f"sleep 300 && printf {stamp} > twin-{stamp}.txt")
    assert not twin["error"], f"startCommandExecution refused the twin task: {twin!r}"
    twin_id = twin["structured"]["taskId"]
    assert isinstance(twin_id, str) and _TASK_ID.fullmatch(twin_id), (
        f"the twin task was issued a taskId of {len(str(twin_id))} characters, not a UUID")
    # Wait until the task runs, so the stop ends a live shell chain rather than a queued task.
    _settled(data, session, twin_id, 60, wanted={"working"})
    stopped = _tool(data, session, "stopTask", taskId=twin_id)
    assert not stopped["error"], f"stopTask with the twin's own id was refused: {stopped!r}"
    # Finishing within 60 s of a 300 s sleep is only possible if the stop ended the process.
    ended = _settled(data, session, twin_id, 60)
    # The stopped chain's shell is killed (SIGKILL, exit 137), which getTask reports as failed.
    assert (ended["taskStatus"], ended.get("exitCode")) == ("failed", 137), (
        f"the twin stopped by its own id ended {ended!r}, expected failed with exit code 137")
    gone = _tool(data, session, "readFiles", paths=[f"twin-{stamp}.txt"])
    assert gone["error"] is True, f"the canceled twin still wrote its file: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
