"""list-code-interpreter-sessions-pages-each-live-session-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-interpreter-sessions-pages-each-live-session-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_ABSENT = "ResourceNotFoundException"


def _wait_for(read, ok, *, within_s, what):
    """Re-read until ``ok`` accepts the value; raise naming the last value past ``within_s``."""
    give_up = time.monotonic() + within_s
    value = read()
    while not ok(value):
        if time.monotonic() > give_up:
            raise AssertionError(f"{what}: not reached in {within_s:.0f}s, last {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _sandbox_status(control, sandbox_id):
    try:
        return control.get_code_interpreter(codeInterpreterId=sandbox_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _ABSENT:
            return None
        raise


def _retire_sandbox(control, sandbox_id):
    """Delete the code interpreter after it settles and wait for its read to report it gone."""
    _wait_for(lambda: _sandbox_status(control, sandbox_id),
              lambda s: s not in ("CREATING", "DELETING"), within_s=240, what="settle")
    try:
        control.delete_code_interpreter(codeInterpreterId=sandbox_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _ABSENT:
            raise
    _wait_for(lambda: _sandbox_status(control, sandbox_id),
              lambda s: s in (None, "DELETED"), within_s=240, what="deletion")


def _close(data, sandbox_id, session_id):
    """Stop the session unless it already reads TERMINATED (a repeat stop is a conflict)."""
    try:
        state = data.get_code_interpreter_session(
            codeInterpreterIdentifier=sandbox_id, sessionId=session_id)["status"]
        if state != "TERMINATED":
            data.stop_code_interpreter_session(codeInterpreterIdentifier=sandbox_id,
                                               sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _ABSENT:
            raise


def _walk(ctx, data, sandbox_id, status, size):
    """Every page of sessions under ``status`` at ``size`` per page, until no nextToken."""
    pages, token = [], None
    while True:
        request = {"codeInterpreterIdentifier": sandbox_id, "status": status, "maxResults": size}
        if token:
            request["nextToken"] = token
        answer = data.list_code_interpreter_sessions(**request)
        pages.append(answer["items"])
        token = answer.get("nextToken")
        if not token:
            return pages
        if (ctx.time_left() or 900.0) < 60:
            raise AssertionError(f"still paging {status} sessions after {len(pages)} page(s)")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging ListCodeInterpreterSessions one at a time yields each live session exactly once
    with its name, and a stopped session leaves the READY pages for the TERMINATED ones.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    base = "sim2real_" + ctx.unique_name("").replace("-", "_")[:38]
    sandbox_id = control.create_code_interpreter(
        name=base, networkConfiguration={"networkMode": "SANDBOX"}, tags={"sim2real": CHECK},
    )["codeInterpreterId"]
    ctx.on_cleanup(lambda s=sandbox_id: _retire_sandbox(control, s))
    assert re.fullmatch(re.escape(base) + r"-[a-zA-Z0-9]{10}", sandbox_id), (
        f"CreateCodeInterpreter answered a {len(sandbox_id)}-character id, expected the name "
        "followed by a hyphen and 10 letters or digits"
    )
    settled = _wait_for(lambda: _sandbox_status(control, sandbox_id),
                        lambda s: s != "CREATING", within_s=240, what="creation")
    assert settled == "READY", f"the code interpreter settled in {settled!r}, expected 'READY'"

    names = {}
    for n in range(3):
        session_name = f"part{n}-{base}"
        sid = data.start_code_interpreter_session(
            codeInterpreterIdentifier=sandbox_id, name=session_name, sessionTimeoutSeconds=600,
        )["sessionId"]
        ctx.on_cleanup(lambda s=sid: _close(data, sandbox_id, s))
        assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", sid), (
            f"StartCodeInterpreterSession answered a {len(sid)}-character sessionId outside "
            "the model's 1-40 letters-or-digits form"
        )
        names[sid] = session_name
    assert len(names) == 3, f"three starts answered {len(names)} distinct sessionId(s)"

    _wait_for(lambda: {s["sessionId"] for p in _walk(ctx, data, sandbox_id, "READY", 100)
                       for s in p},
              lambda ids: ids == set(names), within_s=60, what="all three sessions listed")

    singles = _walk(ctx, data, sandbox_id, "READY", 1)
    sizes = [len(p) for p in singles]
    assert all(n <= 1 for n in sizes), f"maxResults=1 returned page sizes {sizes!r}"
    rows = [s for p in singles for s in p]
    seen = [r["sessionId"] for r in rows]
    assert len(seen) == 3 and set(seen) == set(names), (
        f"paging one at a time yielded {len(seen)} session(s) ({len(set(seen))} distinct), "
        "expected each of the 3 started sessions once"
    )
    for row in rows:
        assert row["name"] == names[row["sessionId"]], (
            f"a listed session is named {row['name']!r}, expected {names[row['sessionId']]!r}"
        )
        assert row["status"] == "READY", f"a READY page carried status {row['status']!r}"
        assert row["codeInterpreterIdentifier"] == sandbox_id, (
            "a listed session names a different code interpreter than the one it was started on"
        )

    stopped = sorted(names)[0]
    data.stop_code_interpreter_session(codeInterpreterIdentifier=sandbox_id, sessionId=stopped)
    remaining = set(names) - {stopped}
    live = _wait_for(
        lambda: [s["sessionId"] for p in _walk(ctx, data, sandbox_id, "READY", 1) for s in p],
        lambda ids: stopped not in ids, within_s=60, what="stopped session leaves READY")
    assert sorted(live) == sorted(remaining), (
        f"after one stop the READY pages held {len(live)} session(s) ({len(set(live))} "
        "distinct), expected each of the other 2 once"
    )
    ended = _wait_for(
        lambda: [s for p in _walk(ctx, data, sandbox_id, "TERMINATED", 1) for s in p],
        lambda found: any(s["sessionId"] == stopped for s in found), within_s=60,
        what="stopped session listed as TERMINATED")
    assert [s["sessionId"] for s in ended] == [stopped], (
        f"the TERMINATED pages held {len(ended)} session(s), expected only the stopped one"
    )
    assert ended[0]["status"] == "TERMINATED", (
        f"the stopped session is listed with status {ended[0]['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
