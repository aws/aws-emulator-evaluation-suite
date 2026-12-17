"""start-browser-session-answer-names-the-session-and-its-automation-stream."""
from __future__ import annotations

import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-browser-session-answer-names-the-session-and-its-automation-stream"
GROUP = "browser"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser every account can start sessions on without creating one.
_BROWSER = "aws.browser.v1"


def _stop(agc, session_id: str) -> None:
    """Stop the session; a session already stopped or gone needs nothing more."""
    try:
        agc.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise


def _listed(agc, name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"browserIdentifier": _BROWSER, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = agc.list_browser_sessions(**kwargs)
        found.extend(s for s in page["items"] if s.get("name") == name)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBrowserSession answers with the new session's id and its automation stream endpoint,
    which GetBrowserSession reports unchanged for the same READY session; the answer has no status.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-tool.html
    """
    agc = ctx.client("bedrock-agentcore")
    name = ctx.unique_name("sim2real-brw-")

    started = agc.start_browser_session(browserIdentifier=_BROWSER, name=name,
                                        sessionTimeoutSeconds=300)
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda: _stop(agc, session_id))

    assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", session_id), (
        f"sessionId {session_id!r} does not have the documented 1-40 alphanumeric form"
    )
    assert started["browserIdentifier"] == _BROWSER, (
        f"the start answer names browser {started['browserIdentifier']!r}, not {_BROWSER!r}"
    )
    assert "status" not in started, (
        f"the start answer carries a status {started.get('status')!r}, which it does not define"
    )
    endpoint = started["streams"]["automationStream"]["streamEndpoint"]
    parsed = urlparse(endpoint)
    assert parsed.scheme == "wss", f"the automation stream endpoint scheme is {parsed.scheme!r}"
    assert session_id in parsed.path, "the automation stream endpoint path does not name the session"

    read = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    assert (read["sessionId"], read["name"], read["status"]) == (session_id, name, "READY"), (
        f"GetBrowserSession read back name {read.get('name')!r} status {read.get('status')!r}"
    )
    assert read["streams"]["automationStream"]["streamEndpoint"] == endpoint, (
        "GetBrowserSession reports a different automation stream endpoint than the start answer"
    )
    assert read["createdAt"] == started["createdAt"], (
        f"createdAt reads {read['createdAt']!r} but the start answer said {started['createdAt']!r}"
    )

    deadline = time.monotonic() + 60
    rows = _listed(agc, name)
    while not rows and time.monotonic() < deadline:
        time.sleep(2)
        rows = _listed(agc, name)
    assert [r["sessionId"] for r in rows] == [session_id], (
        f"ListBrowserSessions holds {len(rows)} session(s) under the new name, not the one started"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
