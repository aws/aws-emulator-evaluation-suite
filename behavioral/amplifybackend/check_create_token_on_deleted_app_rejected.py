"""create-token-on-deleted-app-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-on-deleted-app-rejected"
GROUP = "rejection"
SERVICES = ["amplifybackend"]

BAD_APP = "An error occurred while processing your request: Invalid appId passed."
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
APP_ID = r"d[a-z0-9]{1,19}"


def _delete_app_if_present(amplify, app_id):
    try:
        amplify.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _create_app_paced(amplify, name, check, attempts=7):
    """CreateApp, backing off while it answers its throttle (a BadRequestException whose message
    says the call rate was exceeded); any other refusal raises at once."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return amplify.create_app(name=name, tags={"sim2real": check})["app"]["appId"]
        except ClientError as exc:
            err = exc.response["Error"]
            throttled = err.get("Code") == "BadRequestException" and "Rate exceeded" in err.get("Message", "")
            if not throttled or attempt + 1 == attempts:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _refusal(fn, attempts=10, pause_s=2.0):
    """(code, message) of the first refusal ``fn`` answers; an app deletion takes a moment to reach
    the backend service, so a success is retried a bounded number of times, then raises."""
    last = None
    for attempt in range(attempts):
        try:
            last = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        if attempt + 1 < attempts:
            time.sleep(pause_s)
    raise AssertionError(f"call was never refused in {attempts} attempts; last answer {last!r}")


def _wait_app_gone(amplify, app_id, attempts=15, pause_s=2.0):
    for _ in range(attempts):
        try:
            amplify.get_app(appId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(pause_s)
    raise AssertionError(f"app {app_id!r} still readable after {attempts} reads following DeleteApp")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its app is deleted, CreateToken for that app id and GetToken of a session it issued
    are refused with ValidationException and the invalid-app message, while both succeed before."""
    amplify = ctx.client("amplify")
    backend = ctx.client("amplifybackend")

    app_id = _create_app_paced(amplify, ctx.unique_name("sim2real-behav-abdel-"), CHECK)
    ctx.on_cleanup(lambda a=app_id: _delete_app_if_present(amplify, a))
    assert re.fullmatch(APP_ID, app_id), f"CreateApp minted an app id of unexpected shape (length {len(app_id)})"

    issued = backend.create_token(AppId=app_id)
    assert issued.get("AppId") == app_id, f"CreateToken answered for another app: {issued!r}"
    session_id = issued["SessionId"]
    assert re.fullmatch(UUID, session_id), f"SessionId is not a lowercase UUID (length {len(session_id)})"
    assert re.fullmatch(UUID, issued["ChallengeCode"]), (
        f"ChallengeCode is not a lowercase UUID (length {len(issued['ChallengeCode'])})"
    )
    read = backend.get_token(AppId=app_id, SessionId=session_id)
    assert read.get("ChallengeCode") == issued["ChallengeCode"], (
        f"live session read back {read.get('ChallengeCode')!r}, issued {issued['ChallengeCode']!r}"
    )

    amplify.delete_app(appId=app_id)
    _wait_app_gone(amplify, app_id)

    create_after = _refusal(lambda: backend.create_token(AppId=app_id))
    assert create_after == ("ValidationException", BAD_APP), (
        f"CreateToken on a deleted app answered {create_after!r}"
    )
    read_after = _refusal(lambda: backend.get_token(AppId=app_id, SessionId=session_id), attempts=1)
    assert read_after == ("ValidationException", BAD_APP), (
        f"GetToken of a session issued by a deleted app answered {read_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
