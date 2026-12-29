"""list-browser-sessions-pages-each-open-session-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-browser-sessions-pages-each-open-session-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_GONE = "ResourceNotFoundException"


def _settle(look, done, *, cap_s, goal):
    """Repeat ``look`` until ``done`` holds on it; raise quoting the last look after ``cap_s``."""
    end = time.monotonic() + cap_s
    current = look()
    while not done(current):
        if time.monotonic() > end:
            raise AssertionError(f"{goal}: last saw {current!r} after {cap_s:.0f}s")
        time.sleep(2.0)
        current = look()
    return current


def _state_of(control, browser_id):
    try:
        return control.get_browser(browserId=browser_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _tear_down_browser(control, browser_id):
    """Delete the browser when it is not transitioning, then wait for it to read as gone."""
    _settle(lambda: _state_of(control, browser_id),
            lambda s: s not in ("CREATING", "DELETING"), cap_s=240, goal="browser settled")
    try:
        control.delete_browser(browserId=browser_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    _settle(lambda: _state_of(control, browser_id),
            lambda s: s in (None, "DELETED"), cap_s=240, goal="browser deleted")


def _finish(data, browser_id, session_id):
    """Stop an open session; one already TERMINATED is left alone (stopping it conflicts)."""
    try:
        phase = data.get_browser_session(browserIdentifier=browser_id,
                                         sessionId=session_id)["status"]
        if phase != "TERMINATED":
            data.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


def _all_pages(ctx, data, browser_id, status, per_page):
    """Session summaries under ``status``, ``per_page`` at a time, following nextToken out."""
    collected, cursor = [], None
    while True:
        ask = {"browserIdentifier": browser_id, "status": status, "maxResults": per_page}
        if cursor:
            ask["nextToken"] = cursor
        page = data.list_browser_sessions(**ask)
        collected.append(page["items"])
        cursor = page.get("nextToken")
        if not cursor:
            return collected
        if (ctx.time_left() or 900.0) < 60:
            raise AssertionError(f"{status} listing still paging after {len(collected)} page(s)")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging ListBrowserSessions one at a time returns every open session exactly once with
    its name, and a stopped session moves from the READY pages to the TERMINATED ones.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    label = "sim2real_" + ctx.unique_name("").replace("-", "_")[:38]
    browser_id = control.create_browser(
        name=label, networkConfiguration={"networkMode": "PUBLIC"}, tags={"sim2real": CHECK},
    )["browserId"]
    ctx.on_cleanup(lambda b=browser_id: _tear_down_browser(control, b))
    assert re.fullmatch(re.escape(label) + r"-[a-zA-Z0-9]{10}", browser_id), (
        f"CreateBrowser answered a {len(browser_id)}-character browserId, expected the name "
        "followed by a hyphen and 10 letters or digits"
    )
    phase = _settle(lambda: _state_of(control, browser_id), lambda s: s != "CREATING",
                    cap_s=240, goal="browser ready")
    assert phase == "READY", f"the browser settled in {phase!r}, expected 'READY'"

    named = {}
    for k in range(3):
        title = f"tab{k}-{label}"
        sid = data.start_browser_session(
            browserIdentifier=browser_id, name=title, sessionTimeoutSeconds=600,
        )["sessionId"]
        ctx.on_cleanup(lambda s=sid: _finish(data, browser_id, s))
        assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", sid), (
            f"StartBrowserSession answered a {len(sid)}-character sessionId outside the "
            "model's 1-40 letters-or-digits form"
        )
        named[sid] = title
    assert len(named) == 3, f"three starts answered {len(named)} distinct sessionId(s)"

    _settle(lambda: {s["sessionId"] for p in _all_pages(ctx, data, browser_id, "READY", 100)
                     for s in p},
            lambda ids: ids == set(named), cap_s=60, goal="three open sessions listed")

    one_by_one = _all_pages(ctx, data, browser_id, "READY", 1)
    widths = [len(p) for p in one_by_one]
    assert all(w <= 1 for w in widths), f"maxResults=1 returned page sizes {widths!r}"
    summaries = [s for p in one_by_one for s in p]
    order = [s["sessionId"] for s in summaries]
    assert len(order) == 3 and set(order) == set(named), (
        f"paging one at a time returned {len(order)} session(s) ({len(set(order))} distinct), "
        "expected each of the 3 open sessions once"
    )
    for summary in summaries:
        assert summary["name"] == named[summary["sessionId"]], (
            f"a listed session carries name {summary['name']!r}, "
            f"expected {named[summary['sessionId']]!r}"
        )
        assert summary["status"] == "READY", (
            f"a READY page listed a session in status {summary['status']!r}"
        )
        assert summary["browserIdentifier"] == browser_id, (
            "a listed session names a browser other than the one it was started on"
        )

    closed = sorted(named)[-1]
    data.stop_browser_session(browserIdentifier=browser_id, sessionId=closed)
    still_open = sorted(set(named) - {closed})
    ready_now = _settle(
        lambda: [s["sessionId"] for p in _all_pages(ctx, data, browser_id, "READY", 1) for s in p],
        lambda ids: closed not in ids, cap_s=60, goal="stopped session gone from READY")
    assert sorted(ready_now) == still_open, (
        f"after one stop the READY pages listed {len(ready_now)} session(s) "
        f"({len(set(ready_now))} distinct), expected each of the other 2 once"
    )
    finished = _settle(
        lambda: [s for p in _all_pages(ctx, data, browser_id, "TERMINATED", 1) for s in p],
        lambda rows: any(r["sessionId"] == closed for r in rows), cap_s=60,
        goal="stopped session listed as TERMINATED")
    assert [r["sessionId"] for r in finished] == [closed], (
        f"the TERMINATED pages listed {len(finished)} session(s), expected only the stopped one"
    )
    assert finished[0]["status"] == "TERMINATED", (
        f"the stopped session is listed in status {finished[0]['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
