"""list-code-interpreter-sessions-separates-live-and-stopped-namesakes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-interpreter-sessions-separates-live-and-stopped-namesakes"
GROUP = "code-interpreter-sessions"
SERVICES = ["bedrock-agentcore"]

_INTERPRETER = "aws.codeinterpreter.v1"
_ID_SHAPE = re.compile(r"^[0-9a-zA-Z]{1,40}$")
_PAGE_CAP = 30


def _listed(ci, status: str, wanted: set[str]) -> dict[str, dict]:
    """The summaries under ``status`` whose sessionId is in ``wanted``, keyed by id, all pages."""
    out: dict[str, dict] = {}
    req = {"codeInterpreterIdentifier": _INTERPRETER, "status": status, "maxResults": 50}
    for _ in range(_PAGE_CAP):
        resp = ci.list_code_interpreter_sessions(**req)
        for item in resp["items"]:
            if item["sessionId"] in wanted:
                out[item["sessionId"]] = item
        nxt = resp.get("nextToken")
        if not nxt:
            return out
        req["nextToken"] = nxt
    raise AssertionError(f"session listing under {status} ran past {_PAGE_CAP} pages")


def _wait_for(read, ok, label: str, budget_s: float):
    end = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {label}; saw {seen!r}")
        time.sleep(2)


def _end_session(ci, sid: str) -> None:
    try:
        state = ci.get_code_interpreter_session(
            codeInterpreterIdentifier=_INTERPRETER, sessionId=sid
        )["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "TERMINATED":
        ci.stop_code_interpreter_session(codeInterpreterIdentifier=_INTERPRETER, sessionId=sid)


def _start(ctx, ci, name: str) -> dict:
    resp = ci.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, name=name, sessionTimeoutSeconds=900
    )
    ctx.on_cleanup(lambda sid=resp["sessionId"]: _end_session(ci, sid))
    assert _ID_SHAPE.match(resp["sessionId"]), f"sessionId {resp['sessionId']!r} breaks the model pattern"
    assert resp["codeInterpreterIdentifier"] == _INTERPRETER, (
        f"start echoed codeInterpreterIdentifier {resp['codeInterpreterIdentifier']!r}"
    )
    return resp


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two code interpreter sessions sharing one name list as distinct READY entries; stopping one
    moves only that one under TERMINATED while its namesake stays listed under READY.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_ListCodeInterpreterSessions.html
    """
    ci = ctx.client("bedrock-agentcore")
    shared_name = ctx.unique_name("sim2real-lcis-")

    kept = _start(ctx, ci, shared_name)
    ended = _start(ctx, ci, shared_name)
    ids = {kept["sessionId"], ended["sessionId"]}
    assert len(ids) == 2, f"two starts under one name returned the same session id {ids!r}"

    span = max(60.0, min(240.0, ctx.time_left() / 3))
    live = _wait_for(lambda: _listed(ci, "READY", ids), lambda m: set(m) == ids,
                     "both sessions under READY", span)
    for sid, start in ((kept["sessionId"], kept), (ended["sessionId"], ended)):
        row = live[sid]
        assert row["name"] == shared_name, f"session listed with name {row.get('name')!r}"
        assert row["status"] == "READY", f"READY listing carried status {row['status']!r}"
        assert row["codeInterpreterIdentifier"] == _INTERPRETER, f"listed identifier in {row!r}"
        assert row["createdAt"] == start["createdAt"], (
            f"listed createdAt {row['createdAt']!r} is not the start's {start['createdAt']!r}"
        )

    ci.stop_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, sessionId=ended["sessionId"]
    )
    gone = _wait_for(lambda: _listed(ci, "TERMINATED", ids), lambda m: set(m) == {ended["sessionId"]},
                     "only the stopped session under TERMINATED",
                     max(60.0, min(240.0, ctx.time_left() / 3)))
    assert gone[ended["sessionId"]]["status"] == "TERMINATED", f"stopped row {gone!r}"
    assert gone[ended["sessionId"]]["name"] == shared_name, f"stopped row lost its name: {gone!r}"

    _wait_for(lambda: _listed(ci, "READY", ids), lambda m: set(m) == {kept["sessionId"]},
              "only the session left running under READY",
              max(60.0, min(240.0, ctx.time_left() / 3)))
    single = ci.get_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, sessionId=kept["sessionId"]
    )
    assert single["status"] == "READY", f"the untouched namesake reads {single['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
