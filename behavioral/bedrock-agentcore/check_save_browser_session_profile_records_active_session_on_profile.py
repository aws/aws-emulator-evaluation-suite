"""save-browser-session-profile-records-active-session-on-profile."""
from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "save-browser-session-profile-records-active-session-on-profile"
GROUP = "browser-profiles"
SERVICES = ["bedrock-agentcore"]

# BrowserProfileId and a custom BrowserId: ^[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}$.
_RESOURCE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}")
# BrowserSessionId: ^[0-9a-zA-Z]{1,40}$.
_SESSION_ID = re.compile(r"[0-9a-zA-Z]{1,40}")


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
    return uuid.uuid4().hex + "a"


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


def _browser(ctx, control) -> str:
    name = ctx.unique_name("sim2real_kiosk").replace("-", "_")[:48]
    made = control.create_browser(name=name, networkConfiguration={"networkMode": "PUBLIC"},
                                  clientToken=_token(), tags={"sim2real": CHECK})
    browser_id = made["browserId"]
    ctx.on_cleanup(_gone_ok(lambda: control.delete_browser(browserId=browser_id, clientToken=_token())))
    assert _RESOURCE_ID.fullmatch(browser_id), f"browserId {browser_id!r} is outside the BrowserId pattern"
    status = _until(ctx, lambda: control.get_browser(browserId=browser_id)["status"],
                    lambda s: s != "CREATING", "browser never left CREATING", 300, 240)
    assert status == "READY", f"browser settled as {status!r}, expected 'READY'"
    return browser_id


def _session(ctx, data, browser_id: str, **extra) -> str:
    started = data.start_browser_session(browserIdentifier=browser_id, name=ctx.unique_name("sim2real-tab"),
                                         sessionTimeoutSeconds=600, clientToken=_token(), **extra)
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _end_session(data, browser_id, sid))
    assert _SESSION_ID.fullmatch(session_id), f"sessionId {session_id!r} is outside the BrowserSessionId pattern"
    assert started["browserIdentifier"] == browser_id, f"session started on {started['browserIdentifier']!r}"
    status = _until(ctx, lambda: data.get_browser_session(browserIdentifier=browser_id, sessionId=session_id)["status"],
                    lambda s: s == "READY" or s == "TERMINATED", "session never became READY", 240, 180)
    assert status == "READY", f"session settled as {status!r}, expected 'READY'"
    return session_id


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SaveBrowserSessionProfile from an active session echoes the profile, browser and session,
    the profile then names that session and browser as its last save, and a new session loads it.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    browser_id = _browser(ctx, control)

    made = control.create_browser_profile(name=ctx.unique_name("sim2real_cart").replace("-", "_")[:48],
                                          clientToken=_token(), tags={"sim2real": CHECK})
    profile_id = made["profileId"]
    ctx.on_cleanup(_gone_ok(lambda: control.delete_browser_profile(profileId=profile_id, clientToken=_token())))
    assert _RESOURCE_ID.fullmatch(profile_id), f"profileId {profile_id!r} is outside the BrowserProfileId pattern"
    assert made["profileArn"] == (
        f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:browser-profile/{profile_id}"
    ), f"profileArn {made['profileArn']!r} does not name this region, account and profile"
    fresh = control.get_browser_profile(profileId=profile_id)
    assert "lastSavedBrowserSessionId" not in fresh, (
        f"a profile never saved already names session {fresh.get('lastSavedBrowserSessionId')!r}"
    )

    session_id = _session(ctx, data, browser_id)
    before_save = datetime.now(timezone.utc)
    saved = data.save_browser_session_profile(profileIdentifier=profile_id, browserIdentifier=browser_id,
                                              sessionId=session_id, clientToken=_token())
    echoed = (saved["profileIdentifier"], saved["browserIdentifier"], saved["sessionId"])
    assert echoed == (profile_id, browser_id, session_id), (
        f"save answered (profile, browser, session) that differ from the request: {echoed!r}"
    )

    profile = _until(ctx, lambda: control.get_browser_profile(profileId=profile_id),
                     lambda p: p["status"] != "SAVING", "profile never left SAVING", 180)
    got = (profile["status"], profile.get("lastSavedBrowserSessionId"), profile.get("lastSavedBrowserId"))
    assert got == ("READY", session_id, browser_id), (
        f"profile (status, last saved session matches, last saved browser matches) "
        f"{(got[0], got[1] == session_id, got[2] == browser_id)!r}, expected ('READY', True, True)"
    )
    # The 5 s allowance absorbs clock skew between this host and the service.
    skew = timedelta(seconds=5)
    after_save = datetime.now(timezone.utc)
    stamped = profile["lastSavedAt"]
    assert isinstance(stamped, datetime) and before_save - skew <= stamped <= after_save + skew, (
        f"lastSavedAt {stamped!r} falls outside the save call's window "
        f"{before_save.isoformat()} .. {after_save.isoformat()} (5 s allowance)"
    )

    reuse_id = _session(ctx, data, browser_id, profileConfiguration={"profileIdentifier": profile_id})
    loaded = data.get_browser_session(browserIdentifier=browser_id, sessionId=reuse_id)
    assert loaded.get("profileConfiguration") == {"profileIdentifier": profile_id}, (
        f"a session started from the saved profile reports profileConfiguration "
        f"{loaded.get('profileConfiguration')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
