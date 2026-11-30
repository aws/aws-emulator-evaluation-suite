"""challenge-token-scoped-to-issuing-app-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "challenge-token-scoped-to-issuing-app-rejected"
GROUP = "rejection"
SERVICES = ["amplifybackend"]

NO_CODE = "An error occurred while processing your request: Login code not found"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
APP_ID = r"d[a-z0-9]{1,19}"


def _drop_app(amplify, app_id):
    try:
        amplify.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refused(fn):
    """(code, message) of the refusal ``fn`` answers; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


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


def _new_app(ctx, amplify, label):
    app_id = _create_app_paced(amplify, ctx.unique_name(f"sim2real-behav-ab{label}-"), CHECK)
    assert re.fullmatch(APP_ID, app_id), f"CreateApp minted an app id of unexpected shape (length {len(app_id)})"
    ctx.on_cleanup(lambda a=app_id: _drop_app(amplify, a))
    return app_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A challenge session is readable and removable only through the app that issued it: another
    app's GetToken is refused as not found and its DeleteToken leaves the session intact, and the
    session's ttl is an epoch-seconds expiry after the moment it was issued."""
    amplify = ctx.client("amplify")
    backend = ctx.client("amplifybackend")
    owner = _new_app(ctx, amplify, "own")
    other = _new_app(ctx, amplify, "oth")

    before = time.time()
    issued = backend.create_token(AppId=owner)
    session_id, code = issued["SessionId"], issued["ChallengeCode"]
    assert re.fullmatch(UUID, session_id), f"SessionId is not a lowercase UUID (length {len(session_id)})"
    assert re.fullmatch(UUID, code), f"ChallengeCode is not a lowercase UUID (length {len(code)})"
    ttl = issued.get("Ttl", "")
    assert ttl.isdigit(), f"ttl is not epoch seconds: {ttl!r}"
    assert int(ttl) > before - 30, f"ttl {ttl!r} is not after issue time {int(before)}"

    foreign_read = _refused(lambda: backend.get_token(AppId=other, SessionId=session_id))
    assert foreign_read == ("ResourceNotFoundException", NO_CODE), (
        f"another app's GetToken answered {foreign_read!r}"
    )
    foreign_delete = backend.delete_token(AppId=other, SessionId=session_id)
    assert foreign_delete.get("IsSuccess") is True, f"another app's DeleteToken: {foreign_delete!r}"

    still = backend.get_token(AppId=owner, SessionId=session_id)
    assert (still.get("AppId"), still.get("SessionId"), still.get("ChallengeCode")) == (
        owner, session_id, code
    ), f"issuing app no longer reads its session intact: {still!r}"

    removed = backend.delete_token(AppId=owner, SessionId=session_id)
    assert removed.get("IsSuccess") is True, f"issuing app's DeleteToken: {removed!r}"
    gone = _refused(lambda: backend.get_token(AppId=owner, SessionId=session_id))
    assert gone == ("ResourceNotFoundException", NO_CODE), (
        f"GetToken after the issuing app removed the session answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
