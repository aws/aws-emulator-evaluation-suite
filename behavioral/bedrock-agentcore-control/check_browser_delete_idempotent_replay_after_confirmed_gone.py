"""browser-delete-idempotent-replay-after-confirmed-gone."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-delete-idempotent-replay-after-confirmed-gone"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sandbox_name(ctx, prefix: str) -> str:
    raw = ctx.unique_name(prefix)
    cleaned = "".join(c for c in raw if c.isalnum() or c == "_")
    if not cleaned or not cleaned[0].isalpha():
        cleaned = "a" + cleaned
    return cleaned[:48]


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn`` raises exactly ``(code, message)``; raise if it unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == code, f"expected code {code!r}, got {err['Code']!r}: {err.get('Message')!r}"
        assert err["Message"] == message, (
            f"expected message {message!r}, got {err['Message']!r}"
        )
        return
    raise AssertionError(f"expected the call to be refused with {code!r}, but it succeeded: {result!r}")


def _wait_for_terminal_status(bac, browser_id: str, *, timeout_s: float = 180.0, interval_s: float = 3.0):
    deadline = time.monotonic() + timeout_s
    while True:
        state = bac.get_browser(browserId=browser_id)
        if state["status"] != "CREATING":
            return state
        assert time.monotonic() < deadline, (
            f"browser {browser_id!r} still CREATING after {timeout_s}s"
        )
        time.sleep(interval_s)


def _wait_until_gone(bac, browser_id: str, *, timeout_s: float = 180.0, interval_s: float = 3.0) -> None:
    """Poll GetBrowser until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            bac.get_browser(browserId=browser_id)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"browser {browser_id!r} still readable (not gone) after {timeout_s}s")
        time.sleep(interval_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DeleteBrowser replayed with its original clientToken, once the browser is
    confirmed gone, returns the first call's browserId and status; a GetBrowser and
    a differently tokened DeleteBrowser on the same id fail with AWS's exact not-found message.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = _sandbox_name(ctx, "sim2realbdr")

    created = bac.create_browser(name=name, networkConfiguration={"networkMode": "PUBLIC"})
    browser_id = created["browserId"]
    ctx.on_cleanup(_teardown(
        lambda: bac.delete_browser(browserId=browser_id), "ResourceNotFoundException"
    ))

    ready = _wait_for_terminal_status(bac, browser_id)
    assert ready["status"] == "READY", f"expected terminal status READY, got {ready['status']!r}"
    assert ready["name"] == name, f"expected name {name!r}, got {ready['name']!r}"

    token1 = ctx.unique_name("sim2real-browserdel-token1-")
    first = bac.delete_browser(browserId=browser_id, clientToken=token1)
    assert first["browserId"] == browser_id, (
        f"first delete returned browserId {first['browserId']!r}, expected {browser_id!r}"
    )

    _wait_until_gone(bac, browser_id)

    replay = bac.delete_browser(browserId=browser_id, clientToken=token1)
    assert replay["browserId"] == first["browserId"], (
        f"replay with the original token returned browserId {replay['browserId']!r}, "
        f"expected the first call's {first['browserId']!r}"
    )
    assert replay["status"] == first["status"], (
        f"replay with the original token returned status {replay['status']!r}, "
        f"expected the first call's {first['status']!r}"
    )

    _GONE = ("ResourceNotFoundException", f"Browser with ID {browser_id} does not exist")
    expect_error(lambda: bac.get_browser(browserId=browser_id), *_GONE)

    token2 = ctx.unique_name("sim2real-browserdel-token2-")
    expect_error(lambda: bac.delete_browser(browserId=browser_id, clientToken=token2), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
