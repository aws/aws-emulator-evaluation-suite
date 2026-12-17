"""invoke-browser-mouse-move-outside-session-viewport-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-browser-mouse-move-outside-session-viewport-rejected"
GROUP = "browser-action"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser every account can open sessions on without creating one.
_BROWSER = "aws.browser.v1"
_WIDTH, _HEIGHT = 1024, 768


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


def _move(client, session_id: str, x: int, y: int):
    """Send one mouseMove; return the mouseMove result, or (code, message) when refused."""
    try:
        resp = client.invoke_browser(browserIdentifier=_BROWSER, sessionId=session_id,
                                     action={"mouseMove": {"x": x, "y": y}})
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return resp["result"]["mouseMove"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Mouse coordinates are bounded by the session's own viewport: 1 and size-2 on each axis are
    accepted, 0 and size-1 are refused naming those bounds, and in-bound moves still succeed after.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-invoke.html
    """
    client = ctx.client("bedrock-agentcore")
    started = client.start_browser_session(browserIdentifier=_BROWSER,
                                           name=ctx.unique_name("sim2real-viewport"),
                                           sessionTimeoutSeconds=900,
                                           viewPort={"width": _WIDTH, "height": _HEIGHT})
    session_id = started["sessionId"]
    ctx.on_cleanup(_teardown(
        lambda sid=session_id: client.stop_browser_session(browserIdentifier=_BROWSER, sessionId=sid),
        "ResourceNotFoundException"))
    view = client.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)["viewPort"]
    assert view == {"width": _WIDTH, "height": _HEIGHT}, f"the session reports viewPort {view!r}"

    ok = {"status": "SUCCESS"}
    max_x, max_y = _WIDTH - 2, _HEIGHT - 2
    for x, y in ((1, 1), (max_x, max_y)):
        got = _move(client, session_id, x, y)
        assert got == ok, f"a move to the bound ({x}, {y}) was answered {got!r}"

    for x, y in ((0, 1), (max_x + 1, 1), (1, 0), (1, max_y + 1)):
        got = _move(client, session_id, x, y)
        want = ("ValidationException",
                f"Coordinates (x={x}, y={y}) must be strictly within viewport bounds "
                f"(1 to {max_x}, 1 to {max_y})")
        assert got == want, f"a move one past the bound to ({x}, {y}) was answered {got!r}"

    got = _move(client, session_id, _WIDTH // 2, _HEIGHT // 2)
    assert got == ok, f"after the refusals, a move to the centre was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
