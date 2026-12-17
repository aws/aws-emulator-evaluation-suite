"""invoke-browser-empty-action-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-browser-empty-action-rejected"
GROUP = "union-validation"
SERVICES = ["bedrock-agentcore"]

_BROWSER = "aws.browser.v1"
_EXPECTED_MESSAGE = (
    "No valid action member set in BrowserAction union. Ensure exactly one action "
    "(e.g. mouseClick, keyShortcut) is specified with correct casing."
)


def _rejected_with(fn):
    """The (code, message) pair ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"InvokeBrowser accepted an action with no member and answered {out!r}")


def _stop(agentcore, session_id: str) -> None:
    """End the session, then poll until it is TERMINATED."""
    try:
        agentcore.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise
    give_up = time.monotonic() + 120.0
    while agentcore.get_browser_session(browserIdentifier=_BROWSER,
                                        sessionId=session_id)["status"] != "TERMINATED":
        if time.monotonic() > give_up:
            raise AssertionError("browser session did not reach TERMINATED after stop")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An InvokeBrowser action object that sets no BrowserAction member is refused with
    ValidationException, while a screenshot action on the same session returns a screenshot result.
    """
    agentcore = ctx.client("bedrock-agentcore")
    # The SDK refuses an empty union locally; the request must reach the service.
    unchecked = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))

    session_id = agentcore.start_browser_session(
        browserIdentifier=_BROWSER, name=ctx.unique_name("sim2real-noaction")[:100],
        sessionTimeoutSeconds=300,
    )["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _stop(agentcore, sid))

    code, message = _rejected_with(lambda: unchecked.invoke_browser(
        browserIdentifier=_BROWSER, sessionId=session_id, action={}))
    assert (code, message) == ("ValidationException", _EXPECTED_MESSAGE), (
        f"expected ('ValidationException', {_EXPECTED_MESSAGE!r}), got {(code, message)!r}"
    )

    shot = unchecked.invoke_browser(browserIdentifier=_BROWSER, sessionId=session_id,
                                    action={"screenshot": {}})["result"]
    assert set(shot) == {"screenshot"}, f"a screenshot action answered members {sorted(shot)!r}"
    assert shot["screenshot"]["status"] == "SUCCESS", (
        f"the screenshot result reads {shot['screenshot'].get('status')!r}, not SUCCESS"
    )
    image = shot["screenshot"].get("data") or b""
    assert image[:8] == b"\x89PNG\r\n\x1a\n" or image[:3] == b"\xff\xd8\xff", (
        f"the screenshot carries {len(image)} bytes starting {image[:8]!r}, not an image"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
