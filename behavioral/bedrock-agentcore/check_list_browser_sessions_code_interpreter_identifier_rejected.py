"""list-browser-sessions-code-interpreter-identifier-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-browser-sessions-code-interpreter-identifier-rejected"
GROUP = "browser-sessions"
SERVICES = ["bedrock-agentcore"]

_CODE_INTERPRETER = "aws.codeinterpreter.v1"
_BROWSER = "aws.browser.v1"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the listing was expected to be refused but answered {answer!r}")


def _ready_ids(lister, **ident) -> set[str]:
    ids: set[str] = set()
    req = {**ident, "status": "READY", "maxResults": 100}
    for _ in range(30):
        page = lister(**req)
        ids.update(item["sessionId"] for item in page["items"])
        if not page.get("nextToken"):
            return ids
        req["nextToken"] = page["nextToken"]
    raise AssertionError("READY listing did not end within 30 pages")


def _await_ready(client, sid: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        if sid in _ready_ids(client.list_code_interpreter_sessions,
                             codeInterpreterIdentifier=_CODE_INTERPRETER):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the started session was not listed under READY in {budget_s:.0f}s")
        time.sleep(2)


def _close(client, sid: str) -> None:
    try:
        now = client.get_code_interpreter_session(
            codeInterpreterIdentifier=_CODE_INTERPRETER, sessionId=sid
        )["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if now != "TERMINATED":
        client.stop_code_interpreter_session(codeInterpreterIdentifier=_CODE_INTERPRETER, sessionId=sid)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBrowserSessions refuses a code interpreter identifier as an unknown browser, while that
    identifier lists its own live session through ListCodeInterpreterSessions.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_ListBrowserSessions.html
    """
    client = ctx.client("bedrock-agentcore")
    label = ctx.unique_name("sim2real-lbsx-")

    sid = client.start_code_interpreter_session(
        codeInterpreterIdentifier=_CODE_INTERPRETER, name=label, sessionTimeoutSeconds=900
    )["sessionId"]
    ctx.on_cleanup(lambda s=sid: _close(client, s))

    _await_ready(client, sid, max(60.0, min(240.0, ctx.time_left() / 3)))

    browser_ids = _ready_ids(client.list_browser_sessions, browserIdentifier=_BROWSER)
    assert sid not in browser_ids, "a code interpreter session listed among browser sessions"

    got = _refusal(lambda: client.list_browser_sessions(
        browserIdentifier=_CODE_INTERPRETER, status="READY", maxResults=100
    ))
    assert got == ("ResourceNotFoundException", f"Browser not found: {_CODE_INTERPRETER}"), (
        f"listing browser sessions under {_CODE_INTERPRETER!r} answered {got!r}"
    )

    still = client.get_code_interpreter_session(
        codeInterpreterIdentifier=_CODE_INTERPRETER, sessionId=sid
    )
    assert still["status"] == "READY", f"the code interpreter session reads {still['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
