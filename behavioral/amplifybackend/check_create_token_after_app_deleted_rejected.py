"""create-token-after-app-deleted-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-after-app-deleted-rejected"
GROUP = "state"
SERVICES = ["amplifybackend"]

_INVALID_APP = "An error occurred while processing your request: Invalid appId passed."
_APP_ID = re.compile(r"d[a-z0-9]+")
_SESSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_NEVER_MINTED = "d0000000000000"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateToken issues a challenge for a live Amplify app and refuses the same app id once the
    app is deleted, exactly as it refuses an id never minted, while a twin live app still gets one."""
    amplify = ctx.client("amplify")
    ab = ctx.client("amplifybackend")

    doomed = _new_app(ctx, amplify, "abtok-a-")
    twin = _new_app(ctx, amplify, "abtok-b-")

    live = _challenge(ctx, ab, doomed)
    fetched = ab.get_token(AppId=doomed, SessionId=live["SessionId"])
    assert fetched["ChallengeCode"] == live["ChallengeCode"], "GetToken lost the live challenge"

    amplify.delete_app(appId=doomed)
    code, message, status = _refusal(lambda: amplify.get_app(appId=doomed))
    assert (code, status) == ("NotFoundException", 404), f"GetApp of the deleted app: {code} {status}"
    assert message.startswith("App ") and message.endswith(" not found."), (
        f"GetApp of the deleted app answered message {message!r}"
    )

    invalid = ("ValidationException", _INVALID_APP, 400)
    after = _refusal(lambda: ab.create_token(AppId=doomed))
    assert after == invalid, f"CreateToken on the deleted app answered {after!r}"
    old = _refusal(lambda: ab.get_token(AppId=doomed, SessionId=live["SessionId"]))
    assert old == invalid, f"GetToken of the deleted app's session answered {old!r}"
    unknown = _refusal(lambda: ab.create_token(AppId=_NEVER_MINTED))
    assert unknown == after, f"CreateToken on a never-minted id answered {unknown!r}, not {after!r}"

    _challenge(ctx, ab, twin)


def _new_app(ctx, amplify, prefix):
    """Create an Amplify app, register its delete and return its shape-checked id."""
    app_id = amplify.create_app(name=ctx.unique_name(prefix), tags={"check": CHECK})["app"]["appId"]
    ctx.on_cleanup(_teardown(lambda: amplify.delete_app(appId=app_id), "NotFoundException"))
    assert _APP_ID.fullmatch(app_id), f"CreateApp minted an app id of unexpected shape ({len(app_id)} chars)"
    return app_id


def _challenge(ctx, ab, app_id):
    """CreateToken for ``app_id``: the answer names that app and carries a session and a code."""
    got = ab.create_token(AppId=app_id)
    session_id = got["SessionId"]
    # Once the app is gone the service answers its deleted app id with ValidationException,
    # which is that id's not-found here.
    ctx.on_cleanup(_teardown(
        lambda: ab.delete_token(AppId=app_id, SessionId=session_id), "ValidationException"
    ))
    assert got["AppId"] == app_id, "CreateToken answered for another app"
    assert _SESSION_ID.fullmatch(session_id), (
        f"SessionId is not a lowercase UUID ({len(session_id)} chars, {session_id.count('-')} hyphens)"
    )
    code = got["ChallengeCode"]
    assert isinstance(code, str) and code.strip(), "CreateToken returned no ChallengeCode"
    return got


def _refusal(call):
    """The (code, message, status) a refused call answers; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
