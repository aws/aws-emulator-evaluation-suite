"""invoke-browser-mouse-drag-end-outside-session-viewport-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-browser-mouse-drag-end-outside-session-viewport-rejected"
GROUP = "browser-action"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser every account can open sessions on without creating one.
_BROWSER = "aws.browser.v1"
_WIDTH, _HEIGHT = 800, 600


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


def _drag(client, session_id: str, start: tuple, end: tuple):
    """Send one mouseDrag; return its result, or (code, message) when the call is refused."""
    args = {"startX": start[0], "startY": start[1], "endX": end[0], "endY": end[1]}
    try:
        resp = client.invoke_browser(browserIdentifier=_BROWSER, sessionId=session_id,
                                     action={"mouseDrag": args})
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return resp["result"]["mouseDrag"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A mouseDrag is held to the session's viewport at both ends: an in-bound start with an end one
    past the edge is refused, as is the reverse, while a drag between in-bound points succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-invoke.html
    """
    client = ctx.client("bedrock-agentcore")
    started = client.start_browser_session(browserIdentifier=_BROWSER,
                                           name=ctx.unique_name("sim2real-drag"),
                                           sessionTimeoutSeconds=900,
                                           viewPort={"width": _WIDTH, "height": _HEIGHT})
    session_id = started["sessionId"]
    ctx.on_cleanup(_teardown(
        lambda sid=session_id: client.stop_browser_session(browserIdentifier=_BROWSER, sessionId=sid),
        "ResourceNotFoundException"))

    inside, edge = (100, 100), (_WIDTH - 2, _HEIGHT - 2)
    got = _drag(client, session_id, inside, edge)
    assert got == {"status": "SUCCESS"}, f"a drag from {inside} to the bound {edge} was answered {got!r}"

    bounds = f"(1 to {_WIDTH - 2}, 1 to {_HEIGHT - 2})"
    got = _drag(client, session_id, inside, (_WIDTH - 1, 300))
    assert got == ("ValidationException", f"Coordinates (endX={_WIDTH - 1}, endY=300) must be "
                                          f"strictly within viewport bounds {bounds}"), (
        f"a drag ending one past the right edge was answered {got!r}")
    got = _drag(client, session_id, (400, _HEIGHT - 1), inside)
    assert got == ("ValidationException", f"Coordinates (startX=400, startY={_HEIGHT - 1}) must be "
                                          f"strictly within viewport bounds {bounds}"), (
        f"a drag starting one past the bottom edge was answered {got!r}")

    got = _drag(client, session_id, edge, inside)
    assert got == {"status": "SUCCESS"}, f"after the refusals, a drag back was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
