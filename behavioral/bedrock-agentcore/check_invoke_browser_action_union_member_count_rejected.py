"""invoke-browser-action-union-member-count-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-browser-action-union-member-count-rejected"
GROUP = "browser-action"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser every account can open sessions on without creating one.
_BROWSER = "aws.browser.v1"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_NO_MEMBER = ("No valid action member set in BrowserAction union. Ensure exactly one action "
              "(e.g. mouseClick, keyShortcut) is specified with correct casing.")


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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the action was accepted, expected a refusal: {result!r}")


def _screenshot_png(client, session_id: str) -> bytes:
    """Take one PNG screenshot through InvokeBrowser and return its decoded bytes."""
    resp = client.invoke_browser(browserIdentifier=_BROWSER, sessionId=session_id,
                                 action={"screenshot": {"format": "PNG"}})
    shot = resp["result"]["screenshot"]
    assert shot["status"] == "SUCCESS", f"the screenshot action reported {shot['status']!r}"
    return bytes(shot["data"])


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An InvokeBrowser action carrying no member, or two members of the action union, is refused,
    while the same session still runs a one-member screenshot action and stays READY.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-invoke.html
    """
    client = ctx.client("bedrock-agentcore")
    # Client-side validation is off so the union-shape refusal comes from the service.
    raw = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))

    started = client.start_browser_session(browserIdentifier=_BROWSER,
                                           name=ctx.unique_name("sim2real-union"),
                                           sessionTimeoutSeconds=900)
    session_id = started["sessionId"]
    ctx.on_cleanup(_teardown(
        lambda sid=session_id: client.stop_browser_session(browserIdentifier=_BROWSER, sessionId=sid),
        "ResourceNotFoundException"))

    before = _screenshot_png(client, session_id)
    assert before.startswith(_PNG_MAGIC), f"the control screenshot starts {before[:8]!r}, not PNG"

    empty = _refusal(lambda: raw.invoke_browser(browserIdentifier=_BROWSER, sessionId=session_id,
                                                action={}))
    assert empty == ("ValidationException", _NO_MEMBER), (
        f"an action with no member was answered {empty!r}")

    both = _refusal(lambda: raw.invoke_browser(
        browserIdentifier=_BROWSER, sessionId=session_id,
        action={"mouseMove": {"x": 10, "y": 10}, "screenshot": {"format": "PNG"}}))
    assert both == ("ValidationException", _NO_MEMBER), (
        f"an action with two members was answered {both!r}")

    status = client.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)["status"]
    assert status == "READY", f"after the refused actions the session is {status!r}, expected 'READY'"
    after = _screenshot_png(client, session_id)
    assert after.startswith(_PNG_MAGIC), f"the screenshot after the refusals starts {after[:8]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
