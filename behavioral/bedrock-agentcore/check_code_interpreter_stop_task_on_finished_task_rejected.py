"""code-interpreter-stop-task-on-finished-task-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-stop-task-on-finished-task-rejected"
GROUP = "code-interpreter-tasks"
SERVICES = ["bedrock-agentcore"]

_INTERPRETER = "aws.codeinterpreter.v1"
_FINISHED = ("completed", "failed", "canceled")
_TASK_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _issued_task(started: dict) -> str:
    """The taskId a startCommandExecution result carries, which must be a lowercase UUID."""
    task_id = started["structured"].get("taskId")
    shape = re.sub(r"[0-9a-f]", "h", task_id) if isinstance(task_id, str) else type(task_id).__name__
    assert isinstance(task_id, str) and _TASK_ID.fullmatch(task_id), (
        f"startCommandExecution issued a taskId shaped {shape!r}, expected a lowercase UUID")
    return task_id


def _tool(data, session: str, name: str, **arguments) -> dict:
    """The single result event of one tool call: {"text", "structured", "isError"}."""
    resp = data.invoke_code_interpreter(codeInterpreterIdentifier=_INTERPRETER, sessionId=session,
                                        name=name, arguments=arguments)
    events = list(resp["stream"])
    assert len(events) == 1 and set(events[0]) == {"result"}, f"{name} streamed {events!r}"
    result = events[0]["result"]
    text = "".join(block.get("text", "") for block in result["content"])
    return {"text": text, "structured": result.get("structuredContent") or {},
            "isError": result.get("isError", False)}


def _finished(data, session: str, task_id: str) -> dict:
    """Poll getTask until the task reports a finished status; returns that whole result."""
    deadline = time.monotonic() + 90
    while True:
        got = _tool(data, session, "getTask", taskId=task_id)
        if got["structured"].get("taskStatus") in _FINISHED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"task {task_id!r} never finished; last status {got['structured']!r}")
        time.sleep(2)


def _await_working(data, session: str, task_id: str) -> None:
    """Poll getTask until the task reports status working, so a stop finds its process running."""
    deadline = time.monotonic() + 90
    while True:
        got = _tool(data, session, "getTask", taskId=task_id)
        if got["structured"].get("taskStatus") == "working":
            return
        if got["structured"].get("taskStatus") in _FINISHED or time.monotonic() > deadline:
            raise AssertionError(f"task {task_id!r} never reported working; last result {got!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """stopTask ends a working sandbox task, which getTask then reports canceled with no exit code;
    on a finished task, or an id never issued, it fails as an error result naming the status or the id.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-tool.html
    """
    data = ctx.client("bedrock-agentcore")
    session = data.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, name=ctx.unique_name("sim2real-ci-stoptask"),
        sessionTimeoutSeconds=900)["sessionId"]
    ctx.on_cleanup(_teardown(
        lambda: data.stop_code_interpreter_session(codeInterpreterIdentifier=_INTERPRETER,
                                                   sessionId=session),
        "ResourceNotFoundException"))
    marker = uuid.uuid4().hex[:12]

    quick = _tool(data, session, "startCommandExecution", command=f"echo done-{marker}")
    assert not quick["isError"], f"startCommandExecution was refused: {quick['text']!r}"
    quick_id = _issued_task(quick)
    done = _finished(data, session, quick_id)
    assert (done["isError"], done["structured"]["taskStatus"], done["structured"]["exitCode"]) == (
        False, "completed", 0), f"the echo task ended {done!r}"

    refused = _tool(data, session, "stopTask", taskId=quick_id)
    assert (refused["isError"], refused["text"]) == (
        True, "Error executing tool stop_task: Task cannot be canceled (current status: "
              "TaskStatus.COMPLETED)"), f"stopTask on a completed task answered {refused!r}"
    again = _finished(data, session, quick_id)
    assert again == done, f"the refused stop changed the completed task from {done!r} to {again!r}"

    slow = _tool(data, session, "startCommandExecution", command=f"sleep 120; echo late-{marker}")
    assert not slow["isError"], f"the long task was refused: {slow['text']!r}"
    slow_id = _issued_task(slow)
    assert slow_id != quick_id, "the second startCommandExecution reissued the first task's taskId"
    _await_working(data, session, slow_id)
    cancelled = _tool(data, session, "stopTask", taskId=slow_id)
    assert (cancelled["isError"], cancelled["text"]) == (
        False, "Successfully canceled a command execution task"), (
        f"stopTask on a running task answered {cancelled!r}")
    ended = _finished(data, session, slow_id)
    got = (ended["isError"], ended["structured"])
    assert got == (False, {"taskStatus": "canceled", "stdout": "", "stderr": ""}), (
        f"the stopped task ended {ended!r}, expected status canceled with no exit code and no output")
    twice = _tool(data, session, "stopTask", taskId=slow_id)
    assert (twice["isError"], twice["text"]) == (
        True, "Error executing tool stop_task: Task cannot be canceled (current status: "
              "TaskStatus.CANCELED)"), f"a second stopTask on the stopped task answered {twice!r}"
    unknown = uuid.uuid4().hex
    missing = _tool(data, session, "stopTask", taskId=unknown)
    assert (missing["isError"], missing["text"]) == (
        True, f"Error executing tool stop_task: Task not found: {unknown}"), (
        f"stopTask on a never-issued id answered {missing!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
