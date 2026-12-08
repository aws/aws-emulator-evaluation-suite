"""save-browser-session-profile-rejects-stopped-session."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "save-browser-session-profile-rejects-stopped-session"
GROUP = "browser-profiles"
SERVICES = ["bedrock-agentcore"]


def _wait_s(ctx, cap: float, keep: float) -> float:
    """Seconds to spend waiting: ``cap``, cut to leave ``keep`` of the run's time, never under 20."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(20.0, min(cap, left - keep))


def _until(ctx, read, done, what: str, cap: float, keep: float = 60.0):
    """Re-read until ``done(value)``; raise naming the last value when the wait runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap, keep)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(2)


def _token() -> str:
    return uuid.uuid4().hex + "b"


def _end_session(data, browser_id: str, session_id: str) -> None:
    """Stop the session unless it already reads TERMINATED; a stop on an ended one is refused."""
    try:
        state = data.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "TERMINATED":
        data.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id, clientToken=_token())


def _gone_ok(undo):
    """A teardown running ``undo``; only a not-found answer means it is already gone."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an accepted call fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the save should be refused, it was accepted: {got!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SaveBrowserSessionProfile accepts a session while it is active and refuses the same session
    once stopped, leaving the profile's last save on the earlier one.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    browser_name = ctx.unique_name("sim2real_booth").replace("-", "_")[:48]
    browser_id = control.create_browser(name=browser_name, networkConfiguration={"networkMode": "PUBLIC"},
                                        clientToken=_token(), tags={"sim2real": CHECK})["browserId"]
    ctx.on_cleanup(_gone_ok(lambda: control.delete_browser(browserId=browser_id, clientToken=_token())))
    status = _until(ctx, lambda: control.get_browser(browserId=browser_id)["status"],
                    lambda s: s != "CREATING", "browser never left CREATING", 300, 240)
    assert status == "READY", f"browser settled as {status!r}, expected 'READY'"

    profile_name = ctx.unique_name("sim2real_basket").replace("-", "_")[:48]
    profile_id = control.create_browser_profile(name=profile_name, clientToken=_token(),
                                                tags={"sim2real": CHECK})["profileId"]
    ctx.on_cleanup(_gone_ok(lambda: control.delete_browser_profile(profileId=profile_id, clientToken=_token())))

    session_id = data.start_browser_session(browserIdentifier=browser_id, name=ctx.unique_name("sim2real-pane"),
                                            sessionTimeoutSeconds=600, clientToken=_token())["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _end_session(data, browser_id, sid))
    status = _until(ctx, lambda: data.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)["status"],
                    lambda s: s in ("READY", "TERMINATED"), "session never became READY", 240, 180)
    assert status == "READY", f"session settled as {status!r}, expected 'READY'"

    accepted = data.save_browser_session_profile(profileIdentifier=profile_id, browserIdentifier=browser_id,
                                                 sessionId=session_id, clientToken=_token())
    assert accepted["sessionId"] == session_id, "the save from the active session echoed another session"
    first = _until(ctx, lambda: control.get_browser_profile(profileId=profile_id),
                   lambda p: p["status"] != "SAVING", "profile never left SAVING", 180)
    assert (first["status"], first.get("lastSavedBrowserSessionId") == session_id) == ("READY", True), (
        f"after the accepted save the profile is {first['status']!r} and names the session: "
        f"{first.get('lastSavedBrowserSessionId') == session_id!r}"
    )

    data.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id, clientToken=_token())
    ended = _until(ctx, lambda: data.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)["status"],
                   lambda s: s == "TERMINATED", "the stopped session never read TERMINATED", 120)
    assert ended == "TERMINATED", f"stopped session reads {ended!r}"

    got = _refusal(lambda: data.save_browser_session_profile(
        profileIdentifier=profile_id, browserIdentifier=browser_id, sessionId=session_id, clientToken=_token()))
    # The message is graded as a template: fixed text around the run's own session id.
    code, message = got
    assert code == "ValidationException", f"saving from the stopped session answered code {code!r}"
    assert message.startswith("Browser session ") and message.endswith(" is not active"), (
        f"the refusal's message {message.replace(session_id, '<session>')!r} is not "
        f"'Browser session <session> is not active'"
    )
    assert session_id in message, "the refusal's message does not name the stopped session"

    after = control.get_browser_profile(profileId=profile_id)
    unchanged = (after["status"], after.get("lastSavedBrowserSessionId") == session_id,
                 after.get("lastSavedAt") == first.get("lastSavedAt"))
    assert unchanged == ("READY", True, True), (
        f"the refused save changed the profile: (status, same session, same lastSavedAt) {unchanged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
