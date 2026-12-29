"""list-code-interpreter-sessions-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-interpreter-sessions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_MISSING = "ResourceNotFoundException"
# Base64-shaped like a real continuation value, yet never handed out for this interpreter.
_UNISSUED = "eyJvZmZzZXQiOiAxLCAic2NvcGUiOiAibm9uZSJ9"


def _until(read, ok, *, limit_s, label):
    """Read until ``ok`` holds; raise with the last reading once ``limit_s`` passes."""
    stop_at = time.monotonic() + limit_s
    seen = read()
    while not ok(seen):
        if time.monotonic() > stop_at:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s:.0f}s")
        time.sleep(2.0)
        seen = read()
    return seen


def _interpreter_state(control, interpreter_id):
    try:
        return control.get_code_interpreter(codeInterpreterId=interpreter_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _MISSING:
            return None
        raise


def _drop_interpreter(control, interpreter_id):
    """Delete the interpreter once it has settled, then wait until it reads as gone."""
    _until(lambda: _interpreter_state(control, interpreter_id),
           lambda s: s not in ("CREATING", "DELETING"), limit_s=240, label="interpreter settle")
    try:
        control.delete_code_interpreter(codeInterpreterId=interpreter_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING:
            raise
    _until(lambda: _interpreter_state(control, interpreter_id),
           lambda s: s in (None, "DELETED"), limit_s=240, label="interpreter removal")


def _end_session(data, interpreter_id, session_id):
    """Stop the session unless it already reads TERMINATED (a repeat stop is a conflict)."""
    try:
        state = data.get_code_interpreter_session(
            codeInterpreterIdentifier=interpreter_id, sessionId=session_id)["status"]
        if state != "TERMINATED":
            data.stop_code_interpreter_session(codeInterpreterIdentifier=interpreter_id,
                                               sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING:
            raise


def _refused(call):
    """(code, message) of the error ``call`` raises; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it answered {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListCodeInterpreterSessions follows a nextToken it issued to the other live session and
    refuses one it never issued with ValidationException, leaving the session listing intact.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = "sim2real_" + ctx.unique_name("").replace("-", "_")[:38]
    made = control.create_code_interpreter(
        name=name, networkConfiguration={"networkMode": "SANDBOX"}, tags={"sim2real": CHECK},
    )
    interpreter_id = made["codeInterpreterId"]
    ctx.on_cleanup(lambda i=interpreter_id: _drop_interpreter(control, i))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", interpreter_id), (
        f"CreateCodeInterpreter answered a {len(interpreter_id)}-character id, expected the "
        "name, a hyphen and 10 letters or digits"
    )
    ready = _until(lambda: _interpreter_state(control, interpreter_id),
                   lambda s: s != "CREATING", limit_s=240, label="interpreter creation")
    assert ready == "READY", f"the code interpreter settled in {ready!r}, expected 'READY'"

    started = set()
    for label in ("first", "second"):
        sid = data.start_code_interpreter_session(
            codeInterpreterIdentifier=interpreter_id, name=f"{label}-{name}"[:100],
            sessionTimeoutSeconds=600,
        )["sessionId"]
        ctx.on_cleanup(lambda s=sid: _end_session(data, interpreter_id, s))
        assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", sid), (
            f"StartCodeInterpreterSession answered a {len(sid)}-character sessionId outside "
            "the model's 1-40 letters-or-digits form"
        )
        started.add(sid)
    assert len(started) == 2, "the two StartCodeInterpreterSession calls answered one sessionId"

    def live():
        answer = data.list_code_interpreter_sessions(
            codeInterpreterIdentifier=interpreter_id, status="READY", maxResults=100)
        return sorted(s["sessionId"] for s in answer["items"])

    whole = _until(live, lambda ids: set(ids) == started, limit_s=60, label="both sessions listed")

    first = data.list_code_interpreter_sessions(
        codeInterpreterIdentifier=interpreter_id, status="READY", maxResults=1)
    issued = first.get("nextToken")
    assert len(first["items"]) == 1 and issued, (
        f"maxResults=1 over two sessions gave {len(first['items'])} item(s) and nextToken "
        f"{'present' if issued else 'absent'}, expected one session and a token"
    )
    second = data.list_code_interpreter_sessions(
        codeInterpreterIdentifier=interpreter_id, status="READY", maxResults=1, nextToken=issued)
    walked = [first["items"][0]["sessionId"]] + [s["sessionId"] for s in second["items"]]
    assert sorted(walked) == whole, (
        f"the issued token walked {len(walked)} session(s) ({len(set(walked))} distinct), "
        "expected each of the 2 started sessions once"
    )

    got = _refused(lambda: data.list_code_interpreter_sessions(
        codeInterpreterIdentifier=interpreter_id, status="READY", maxResults=1,
        nextToken=_UNISSUED))
    assert got == ("ValidationException", "Next token for pagination is invalid"), (
        f"ListCodeInterpreterSessions with a nextToken it never issued answered {got!r}"
    )

    after = live()
    assert after == whole, (
        f"after the refused page the listing held {len(after)} session(s), expected the same 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
