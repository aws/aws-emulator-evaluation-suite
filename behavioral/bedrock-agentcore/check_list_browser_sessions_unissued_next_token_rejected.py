"""list-browser-sessions-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-browser-sessions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_NOT_FOUND = "ResourceNotFoundException"
# Shaped like an opaque page cursor; the browser never handed it out.
_NEVER_ISSUED = "c2ltMnJlYWwtY3Vyc29yLW5ldmVyLWlzc3VlZA"


def _await(probe, accept, *, seconds, about):
    """Call ``probe`` until ``accept`` holds on its answer; raise with that answer at ``seconds``."""
    cutoff = time.monotonic() + seconds
    answer = probe()
    while not accept(answer):
        if time.monotonic() > cutoff:
            raise AssertionError(f"{about}: gave up after {seconds:.0f}s at {answer!r}")
        time.sleep(2.0)
        answer = probe()
    return answer


def _browser_status(control, browser_id):
    try:
        return control.get_browser(browserId=browser_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return None
        raise


def _remove_browser(control, browser_id):
    """Delete the browser once it is out of a transition and wait until it no longer reads."""
    _await(lambda: _browser_status(control, browser_id),
           lambda s: s not in ("CREATING", "DELETING"), seconds=240, about="browser settle")
    try:
        control.delete_browser(browserId=browser_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise
    _await(lambda: _browser_status(control, browser_id),
           lambda s: s in (None, "DELETED"), seconds=240, about="browser deletion")


def _stop(data, browser_id, session_id):
    """Stop the session unless it already reads TERMINATED (a second stop is a conflict)."""
    try:
        now = data.get_browser_session(browserIdentifier=browser_id,
                                       sessionId=session_id)["status"]
        if now != "TERMINATED":
            data.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise


def _rejection(send):
    """(code, message) of the error ``send`` raises; an answer instead fails the check."""
    try:
        answer = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the request answered {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListBrowserSessions follows a nextToken it issued to the other open session and refuses
    one it never issued with ValidationException, while the session listing stays the same.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    browser_name = "sim2real_" + ctx.unique_name("").replace("-", "_")[:38]
    browser_id = control.create_browser(
        name=browser_name, networkConfiguration={"networkMode": "PUBLIC"},
        tags={"sim2real": CHECK},
    )["browserId"]
    ctx.on_cleanup(lambda b=browser_id: _remove_browser(control, b))
    assert re.fullmatch(re.escape(browser_name) + r"-[a-zA-Z0-9]{10}", browser_id), (
        f"CreateBrowser answered a {len(browser_id)}-character browserId, expected the name, "
        "a hyphen and 10 letters or digits"
    )
    status = _await(lambda: _browser_status(control, browser_id), lambda s: s != "CREATING",
                    seconds=240, about="browser creation")
    assert status == "READY", f"the browser settled in {status!r}, expected 'READY'"

    opened = set()
    for tag in ("one", "two"):
        sid = data.start_browser_session(
            browserIdentifier=browser_id, name=f"{tag}-{browser_name}", sessionTimeoutSeconds=600,
        )["sessionId"]
        ctx.on_cleanup(lambda s=sid: _stop(data, browser_id, s))
        assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", sid), (
            f"StartBrowserSession answered a {len(sid)}-character sessionId outside the "
            "model's 1-40 letters-or-digits form"
        )
        opened.add(sid)
    assert len(opened) == 2, "two StartBrowserSession calls answered the same sessionId"

    def listing():
        page = data.list_browser_sessions(browserIdentifier=browser_id, status="READY",
                                          maxResults=100)
        return sorted(s["sessionId"] for s in page["items"])

    full = _await(listing, lambda ids: set(ids) == opened, seconds=60, about="both sessions listed")

    head = data.list_browser_sessions(browserIdentifier=browser_id, status="READY", maxResults=1)
    cursor = head.get("nextToken")
    assert len(head["items"]) == 1 and cursor, (
        f"maxResults=1 over two sessions gave {len(head['items'])} item(s) and nextToken "
        f"{'present' if cursor else 'absent'}, expected one session and a token"
    )
    rest = data.list_browser_sessions(browserIdentifier=browser_id, status="READY", maxResults=1,
                                      nextToken=cursor)
    both = [head["items"][0]["sessionId"]] + [s["sessionId"] for s in rest["items"]]
    assert sorted(both) == full, (
        f"the issued token led to {len(both)} session(s) ({len(set(both))} distinct), expected "
        "each of the 2 open sessions once"
    )

    got = _rejection(lambda: data.list_browser_sessions(
        browserIdentifier=browser_id, status="READY", maxResults=1, nextToken=_NEVER_ISSUED))
    assert got == ("ValidationException", "Next token for pagination is invalid"), (
        f"ListBrowserSessions with a nextToken it never issued answered {got!r}"
    )

    again = listing()
    assert again == full, (
        f"after the refused page the listing held {len(again)} session(s), expected the same 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
