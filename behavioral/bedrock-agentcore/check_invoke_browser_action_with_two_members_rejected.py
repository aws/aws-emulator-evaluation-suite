"""invoke-browser-action-with-two-members-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-browser-action-with-two-members-rejected"
GROUP = "union-validation"
SERVICES = ["bedrock-agentcore"]

_BROWSER = "aws.browser.v1"
_EXPECTED_MESSAGE = (
    "No valid action member set in BrowserAction union. Ensure exactly one action "
    "(e.g. mouseClick, keyShortcut) is specified with correct casing."
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected InvokeBrowser to be refused, but it returned {answer!r}")


def _end_session(agentcore, session_id: str) -> None:
    """Stop the session and wait until it reads back TERMINATED."""
    try:
        agentcore.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise
    deadline = time.monotonic() + 120.0
    while True:
        status = agentcore.get_browser_session(browserIdentifier=_BROWSER,
                                               sessionId=session_id)["status"]
        if status == "TERMINATED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"browser session still {status!r} after stop")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeBrowser takes exactly one BrowserAction member: an action naming two members is refused
    with ValidationException, while each member alone succeeds on the same session.
    """
    agentcore = ctx.client("bedrock-agentcore")
    # The SDK refuses a two-member union locally; the request must reach the service.
    raw = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))

    session_id = agentcore.start_browser_session(
        browserIdentifier=_BROWSER, name=ctx.unique_name("sim2real-union")[:100],
        sessionTimeoutSeconds=300,
    )["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _end_session(agentcore, sid))

    move = {"x": 200, "y": 150}
    alone = raw.invoke_browser(browserIdentifier=_BROWSER, sessionId=session_id,
                               action={"mouseMove": move})
    assert set(alone["result"]) == {"mouseMove"} and \
        alone["result"]["mouseMove"]["status"] == "SUCCESS", (
            f"a lone mouseMove answered {alone['result']!r}")

    code, message = _refusal(lambda: raw.invoke_browser(
        browserIdentifier=_BROWSER, sessionId=session_id,
        action={"mouseMove": move, "keyPress": {"key": "tab", "presses": 1}},
    ))
    assert (code, message) == ("ValidationException", _EXPECTED_MESSAGE), (
        f"expected ('ValidationException', {_EXPECTED_MESSAGE!r}), got {(code, message)!r}"
    )

    # The refusal left the session usable: the other member alone now succeeds.
    press = raw.invoke_browser(browserIdentifier=_BROWSER, sessionId=session_id,
                               action={"keyPress": {"key": "tab", "presses": 1}})
    assert set(press["result"]) == {"keyPress"} and \
        press["result"]["keyPress"]["status"] == "SUCCESS", (
            f"a lone keyPress after the refusal answered {press['result']!r}")
    status = agentcore.get_browser_session(browserIdentifier=_BROWSER,
                                           sessionId=session_id)["status"]
    assert status == "READY", f"the session reads {status!r} after the refused action, not READY"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
